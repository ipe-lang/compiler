//! The served listener: the one inbound socket a jailed program serves on.
//!
//! The jail's network posture is a function of the profile alone
//! ([`posture`]): a `network` grant shares the host network, a listener grant
//! without it is `served`, and anything else is `isolated`. Under `served` the
//! launcher binds the granted loopback port on the host, before the jail
//! exists, and hands the listening socket in as the program's standard input;
//! the program's network namespace stays empty, so the socket is its only
//! network endpoint. The launcher tells the runtime its posture through
//! [`JAIL_NET`], which no host value can stand in for.
//!
//! Every way the listener cannot be had (no port, a malformed operator port,
//! a bind the OS refuses, a platform without the handoff) is a
//! [`ServedListenerRefusal`] before the program starts, never a wider jail.

use std::ffi::OsString;

use ipe_runtime_rust::env_grammar::{EnvRefusal, ListenPort};
use ipe_runtime_rust::env_registry::limits::HTTP_BIND;
use ipe_runtime_rust::env_registry::listen::{JAIL_NET, JailNetPosture};

use super::{GrantPort, ListenGrant, SandboxProfile};

/// The network posture the jail gives a program under `profile`.
#[must_use]
pub const fn posture(profile: &SandboxProfile) -> JailNetPosture {
    match (profile.network, served_grant(profile)) {
        (true, _) => JailNetPosture::Shared,
        (false, Some(_)) => JailNetPosture::Served,
        (false, None) => JailNetPosture::Isolated,
    }
}

/// The listener grant the launcher binds for `profile`: its grant under the
/// `served` posture, `None` under every other.
#[must_use]
pub const fn served_grant(profile: &SandboxProfile) -> Option<ListenGrant> {
    match (profile.network, profile.listen) {
        (false, Some(grant)) => Some(grant),
        (true, _) | (false, None) => None,
    }
}

/// The variables the launcher itself sets on a program jailed under `profile`.
///
/// Always [`JAIL_NET`] with the profile's [`posture`]. Under `served`, also
/// the host's values of the listener's operator port variable and
/// `IPE_HTTP_BIND`, when set: the runtime then resolves the same address the
/// launcher bound, or refuses a non-loopback one. They come after the
/// profile's re-exports, so these values are the ones the program sees.
#[must_use]
pub fn launcher_env(
    profile: &SandboxProfile,
    host_env: &dyn Fn(&str) -> Option<OsString>,
) -> Vec<(&'static str, OsString)> {
    let mut env = vec![(JAIL_NET.name(), OsString::from(posture(profile).name()))];
    if let Some(grant) = served_grant(profile) {
        for name in [grant.key().operator_key().name(), HTTP_BIND.name()] {
            if let Some(value) = host_env(name) {
                env.push((name, value));
            }
        }
    }
    env
}

/// Why a served program gets no listener; refused before the program starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServedListenerRefusal {
    /// The program computes its port and the operator variable is unset.
    PortUnknown {
        /// The operator variable that names the port.
        var: &'static str,
    },
    /// The operator port variable is set but is not a port.
    OperatorPort(EnvRefusal),
    /// The OS refused the listener's bind.
    Bind {
        /// The address bound.
        addr: std::net::SocketAddr,
        /// The operator variable that relocates the port.
        var: &'static str,
        /// The bind error's kind, which picks the remedy.
        kind: std::io::ErrorKind,
        /// The bind error, rendered.
        detail: String,
    },
    /// This platform's jail cannot hand a program its listener.
    Unsupported {
        /// Why, for the diagnostic.
        reason: &'static str,
    },
}

impl std::fmt::Display for ServedListenerRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PortUnknown { var } => write!(
                f,
                "the app computes the port it listens on, so `ipe release run` cannot bind \
                 it before the app starts; set {var}=<port> to name it"
            ),
            Self::OperatorPort(refusal) => write!(f, "{refusal}"),
            Self::Bind {
                addr,
                var,
                kind,
                detail,
            } => {
                let remedy = match kind {
                    std::io::ErrorKind::AddrInUse => {
                        format!("stop the process using it, or set {var} to a free port")
                    }
                    std::io::ErrorKind::PermissionDenied => {
                        format!("set {var} to a port of 1024 or above")
                    }
                    _ => format!("set {var} to another port"),
                };
                write!(
                    f,
                    "`ipe release run` cannot listen on {addr} for the app ({detail}); {remedy}"
                )
            }
            Self::Unsupported { reason } => write!(
                f,
                "`ipe release run` cannot hand a jailed app its listener here ({reason}); \
                 refusing to start an app that could not be reached"
            ),
        }
    }
}

/// [`super::RunJailDefect::ServedListener`] with [`ServedListenerRefusal::Unsupported`]
/// when `profile` is `served` on a jail arm without the listener handoff.
///
/// # Errors
///
/// That refusal, for a `served` profile; every other posture passes.
#[cfg(any(target_os = "macos", target_os = "windows", test))]
pub const fn refuse_unhandled(
    profile: &SandboxProfile,
    reason: &'static str,
) -> Result<(), super::RunJailDefect> {
    match posture(profile) {
        JailNetPosture::Served => Err(super::RunJailDefect::ServedListener(
            ServedListenerRefusal::Unsupported { reason },
        )),
        JailNetPosture::Isolated | JailNetPosture::Shared => Ok(()),
    }
}

/// The port the launcher binds for `grant`, resolved with the runtime's own
/// precedence: the operator variable's host value over the program's port.
///
/// # Errors
///
/// [`ServedListenerRefusal::OperatorPort`] for a set operator value that is not
/// a port; [`ServedListenerRefusal::PortUnknown`] for a computed port with the
/// operator variable unset.
pub fn resolve_port(
    grant: ListenGrant,
    host_env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<ListenPort, ServedListenerRefusal> {
    let key = grant.key().operator_key();
    let raw = host_env(key.name())
        .ok_or(std::env::VarError::NotPresent)
        .and_then(|value| value.into_string().map_err(std::env::VarError::NotUnicode));
    let operated = key
        .parse(raw)
        .map_err(ServedListenerRefusal::OperatorPort)?;
    let source = match (grant.port(), operated) {
        (GrantPort::Source(port), _) | (GrantPort::Operator, Some(port)) => port,
        (GrantPort::Operator, None) => {
            return Err(ServedListenerRefusal::PortUnknown { var: key.name() });
        }
    };
    ipe_runtime_rust::system::resolve_listen_port(
        Ok(None),
        (key.name(), Ok(operated)),
        ipe_runtime_rust::system::SourcePort::from_port(source),
    )
    .map(|resolved| resolved.port)
    .map_err(ServedListenerRefusal::OperatorPort)
}

/// Bind the listener a `served` program is handed: `127.0.0.1` on the
/// resolved port, close-on-exec, listening.
///
/// # Errors
///
/// The refusals of [`resolve_port`], then [`ServedListenerRefusal::Bind`]
/// naming the address and the operator variable.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn bind_for_jail(
    grant: ListenGrant,
    host_env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<std::net::TcpListener, ServedListenerRefusal> {
    use rustix::net::{
        AddressFamily, SocketAddrV4, SocketFlags, SocketType, bind, listen, socket_with, sockopt,
    };
    /// The pending-connection queue the handed listener keeps.
    const BACKLOG: i32 = 1024;
    let port = resolve_port(grant, host_env)?;
    let ip = std::net::Ipv4Addr::LOCALHOST;
    let var = grant.key().operator_key().name();
    let refused = |e: rustix::io::Errno| {
        let err = std::io::Error::from(e);
        ServedListenerRefusal::Bind {
            addr: std::net::SocketAddr::from((ip, port.get())),
            var,
            kind: err.kind(),
            detail: err.to_string(),
        }
    };
    let fd = socket_with(
        AddressFamily::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(refused)?;
    sockopt::set_socket_reuseaddr(&fd, true).map_err(refused)?;
    bind(&fd, &SocketAddrV4::new(ip, port.get())).map_err(refused)?;
    listen(&fd, BACKLOG).map_err(refused)?;
    Ok(std::net::TcpListener::from(fd))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use ipe_runtime_rust::env_grammar::ListenPort;
    use ipe_runtime_rust::env_registry::listen::{JAIL_NET, JailNetPosture};

    use super::{ServedListenerRefusal, launcher_env, posture, refuse_unhandled, resolve_port};
    use crate::run_jail::{ListenGrant, RunJailDefect, SandboxProfile};

    /// The grant a `Server.listen` with a computed port lowers to.
    fn dynamic() -> ListenGrant {
        ListenGrant::try_from("server:dynamic".to_owned()).expect("a dynamic server grant parses")
    }

    /// The grant a `Server.listen 8123` lowers to.
    fn literal() -> ListenGrant {
        ListenGrant::try_from("server:8123".to_owned()).expect("a literal server grant parses")
    }

    fn served(grant: ListenGrant) -> SandboxProfile {
        SandboxProfile {
            listen: Some(grant),
            ..SandboxProfile::maximally_isolated()
        }
    }

    fn unset(_: &str) -> Option<OsString> {
        None
    }

    #[test]
    fn the_posture_follows_the_profile_alone() {
        assert_eq!(
            posture(&SandboxProfile::maximally_isolated()),
            JailNetPosture::Isolated
        );
        assert_eq!(posture(&served(literal())), JailNetPosture::Served);
        let shared = SandboxProfile {
            network: true,
            ..served(literal())
        };
        assert_eq!(posture(&shared), JailNetPosture::Shared);
        let network_only = SandboxProfile {
            network: true,
            ..SandboxProfile::maximally_isolated()
        };
        assert_eq!(posture(&network_only), JailNetPosture::Shared);
    }

    #[test]
    fn dynamic_port_without_operator_value_refuses_and_its_remedy_clears_it() {
        let grant = dynamic();
        let var = grant.key().operator_key().name();
        let refused = resolve_port(grant, &unset);
        assert_eq!(refused, Err(ServedListenerRefusal::PortUnknown { var }));
        let text = refused.map_or_else(|r| r.to_string(), |_| String::new());
        assert!(text.contains(&format!("{var}=<port>")), "{text}");
        // The remedy the refusal names is the one that clears it.
        let named = |name: &str| (name == var).then(|| OsString::from("8124"));
        assert_eq!(resolve_port(grant, &named).map(ListenPort::get), Ok(8124));
    }

    #[test]
    fn the_operator_value_overrides_the_source_port() {
        let grant = literal();
        let var = grant.key().operator_key().name();
        assert_eq!(resolve_port(grant, &unset).map(ListenPort::get), Ok(8123));
        let named = |name: &str| (name == var).then(|| OsString::from("9001"));
        assert_eq!(resolve_port(grant, &named).map(ListenPort::get), Ok(9001));
    }

    #[test]
    fn a_malformed_operator_value_refuses_naming_the_variable() {
        for grant in [literal(), dynamic()] {
            let var = grant.key().operator_key().name();
            for raw in ["", "0", "65536", "80 ", "eighty", "-1"] {
                let named = |name: &str| (name == var).then(|| OsString::from(raw));
                let refused = resolve_port(grant, &named);
                assert!(
                    matches!(refused, Err(ServedListenerRefusal::OperatorPort(_))),
                    "{raw:?}: {refused:?}"
                );
                let text = refused.map_or_else(|r| r.to_string(), |_| String::new());
                assert!(text.contains(var), "{raw:?}: {text}");
            }
        }
    }

    #[test]
    fn the_launcher_sets_the_posture_and_only_served_reexports_the_listener() {
        let host = |_: &str| Some(OsString::from("8125"));
        let isolated = launcher_env(&SandboxProfile::maximally_isolated(), &host);
        assert_eq!(
            isolated,
            vec![(
                JAIL_NET.name(),
                OsString::from(JailNetPosture::Isolated.name())
            )]
        );
        let shared = SandboxProfile {
            network: true,
            ..served(literal())
        };
        assert_eq!(
            launcher_env(&shared, &host),
            vec![(
                JAIL_NET.name(),
                OsString::from(JailNetPosture::Shared.name())
            )]
        );
        let grant = literal();
        let names: Vec<&str> = launcher_env(&served(grant), &host)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            [
                JAIL_NET.name(),
                grant.key().operator_key().name(),
                ipe_runtime_rust::env_registry::limits::HTTP_BIND.name(),
            ]
        );
        // An unset listener variable is not re-exported.
        assert_eq!(launcher_env(&served(grant), &unset).len(), 1);
    }

    #[test]
    fn an_arm_without_the_handoff_refuses_a_served_profile_only() {
        assert!(matches!(
            refuse_unhandled(&served(dynamic()), "no handoff"),
            Err(RunJailDefect::ServedListener(
                ServedListenerRefusal::Unsupported {
                    reason: "no handoff"
                }
            ))
        ));
        assert!(refuse_unhandled(&SandboxProfile::maximally_isolated(), "no handoff").is_ok());
        let shared = SandboxProfile {
            network: true,
            ..served(dynamic())
        };
        assert!(refuse_unhandled(&shared, "no handoff").is_ok());
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn the_bound_listener_accepts_and_a_taken_port_refuses_naming_the_remedy() {
        let deadline = std::time::Duration::from_secs(5);
        // Find a free port, then bind it through the launcher.
        let probe = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("a loopback port binds");
        let port = probe.local_addr().expect("a bound address").port();
        drop(probe);
        let grant = dynamic();
        let var = grant.key().operator_key().name();
        let raw = port.to_string();
        let named = |name: &str| (name == var).then(|| OsString::from(raw.as_str()));
        let listener = super::bind_for_jail(grant, &named).expect("the free port binds");
        let addr = listener.local_addr().expect("a bound address");
        assert_eq!(addr.port(), port);
        assert!(addr.ip().is_loopback());
        let client =
            std::net::TcpStream::connect_timeout(&addr, deadline).expect("the listener accepts");
        drop(client);
        // While it is held, a second bind of the same port refuses.
        let refused = super::bind_for_jail(grant, &named);
        assert!(
            matches!(
                refused,
                Err(ServedListenerRefusal::Bind {
                    kind: std::io::ErrorKind::AddrInUse,
                    ..
                })
            ),
            "{refused:?}"
        );
        let text = refused.map_or_else(|r| r.to_string(), |_| String::new());
        assert!(text.contains(var), "{text}");
        drop(listener);
    }
}
