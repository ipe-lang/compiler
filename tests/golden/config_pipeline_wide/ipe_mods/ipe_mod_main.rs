use crate::*;

pub(crate) fn main_server_decoder() -> Decoder<
    RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone,
> {
    let _ipe_recursion_guard = crate::recursion_guard();
    ({
        let __u_cap_0 = "debug".to_string();
        ({
            let __u_cap_1 = json_decode_bool::<IpeError>();
            {
                let __ipe_fn: Box<
                    dyn Fn(Decoder<Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static>>) -> Decoder<RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone>
                        + Send
                        + Sync
                        + 'static,
                > = Box::new(
                    move |__u_eta_9: Decoder<Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static>>| -> Decoder<RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone> {
                        decode_pipeline_optional(
                            __u_cap_0.clone(),
                            __u_cap_1.clone(),
                            false,
                            __u_eta_9,
                        )
                    },
                );
                __ipe_fn
            }
        })
    })(
        ({
            let __u_cap_0 = "zone".to_string();
            ({
                let __u_cap_1 = json_decode_string::<IpeError>();
                {
                    let __ipe_fn: Box<
                        dyn Fn(Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static>>) -> Decoder<Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static>>
                            + Send
                            + Sync
                            + 'static,
                    > = Box::new(
                        move |__u_eta_8: Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static>>| -> Decoder<Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static>> {
                            decode_pipeline_required(
                                __u_cap_0.clone(),
                                __u_cap_1.clone(),
                                __u_eta_8,
                            )
                        },
                    );
                    __ipe_fn
                }
            })
        })(
            ({
                let __u_cap_0 = "region".to_string();
                ({
                    let __u_cap_1 = json_decode_string::<IpeError>();
                    {
                        let __ipe_fn: Box<
                            dyn Fn(Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static>>) -> Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static>>
                                + Send
                                + Sync
                                + 'static,
                        > = Box::new(
                            move |__u_eta_7: Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static>>| -> Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static>> {
                                decode_pipeline_required(
                                    __u_cap_0.clone(),
                                    __u_cap_1.clone(),
                                    __u_eta_7,
                                )
                            },
                        );
                        __ipe_fn
                    }
                })
            })(
                ({
                    let __u_cap_0 = "retries".to_string();
                    ({
                        let __u_cap_1 = json_decode_int::<IpeError>();
                        {
                            let __ipe_fn: Box<
                                dyn Fn(Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>) -> Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static>>
                                    + Send
                                    + Sync
                                    + 'static,
                            > = Box::new(
                                move |__u_eta_6: Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>| -> Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static>> {
                                    decode_pipeline_optional(
                                        __u_cap_0.clone(),
                                        __u_cap_1.clone(),
                                        3i64,
                                        __u_eta_6,
                                    )
                                },
                            );
                            __ipe_fn
                        }
                    })
                })(
                    ({
                        let __u_cap_0 = "timeout".to_string();
                        ({
                            let __u_cap_1 = json_decode_int::<IpeError>();
                            {
                                let __ipe_fn: Box<
                                    dyn Fn(Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>) -> Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>
                                        + Send
                                        + Sync
                                        + 'static,
                                > = Box::new(
                                    move |__u_eta_5: Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>| -> Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>> {
                                        decode_pipeline_required(
                                            __u_cap_0.clone(),
                                            __u_cap_1.clone(),
                                            __u_eta_5,
                                        )
                                    },
                                );
                                __ipe_fn
                            }
                        })
                    })(
                        ({
                            let __u_cap_0 = "logLevel".to_string();
                            ({
                                let __u_cap_1 = json_decode_string::<IpeError>();
                                ({
                                    let __u_cap_2 = "info".to_string();
                                    {
                                        let __ipe_fn: Box<
                                            dyn Fn(Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>) -> Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>
                                                + Send
                                                + Sync
                                                + 'static,
                                        > = Box::new(
                                            move |__u_eta_4: Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>| -> Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>> {
                                                decode_pipeline_optional(
                                                    __u_cap_0.clone(),
                                                    __u_cap_1.clone(),
                                                    __u_cap_2.clone(),
                                                    __u_eta_4,
                                                )
                                            },
                                        );
                                        __ipe_fn
                                    }
                                })
                            })
                        })(
                            ({
                                let __u_cap_0 = "tls".to_string();
                                ({
                                    let __u_cap_1 = json_decode_bool::<IpeError>();
                                    {
                                        let __ipe_fn: Box<
                                            dyn Fn(Decoder<Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>) -> Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>
                                                + Send
                                                + Sync
                                                + 'static,
                                        > = Box::new(
                                            move |__u_eta_3: Decoder<Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>| -> Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>> {
                                                decode_pipeline_required(
                                                    __u_cap_0.clone(),
                                                    __u_cap_1.clone(),
                                                    __u_eta_3,
                                                )
                                            },
                                        );
                                        __ipe_fn
                                    }
                                })
                            })(
                                ({
                                    let __u_cap_0 = "workers".to_string();
                                    ({
                                        let __u_cap_1 = json_decode_int::<IpeError>();
                                        {
                                            let __ipe_fn: Box<
                                                dyn Fn(Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>) -> Decoder<Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>
                                                    + Send
                                                    + Sync
                                                    + 'static,
                                            > = Box::new(
                                                move |__u_eta_2: Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>| -> Decoder<Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>> {
                                                    decode_pipeline_optional(
                                                        __u_cap_0.clone(),
                                                        __u_cap_1.clone(),
                                                        4i64,
                                                        __u_eta_2,
                                                    )
                                                },
                                            );
                                            __ipe_fn
                                        }
                                    })
                                })(
                                    ({
                                        let __u_cap_0 = "port".to_string();
                                        ({
                                            let __u_cap_1 = json_decode_int::<IpeError>();
                                            {
                                                let __ipe_fn: Box<
                                                    dyn Fn(Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>) -> Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>
                                                        + Send
                                                        + Sync
                                                        + 'static,
                                                > = Box::new(
                                                    move |__u_eta_1: Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>| -> Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>> {
                                                        decode_pipeline_required(
                                                            __u_cap_0.clone(),
                                                            __u_cap_1.clone(),
                                                            __u_eta_1,
                                                        )
                                                    },
                                                );
                                                __ipe_fn
                                            }
                                        })
                                    })(
                                        ({
                                            let __u_cap_0 = "host".to_string();
                                            ({
                                                let __u_cap_1 = json_decode_string::<IpeError>();
                                                {
                                                    let __ipe_fn: Box<
                                                        dyn Fn(Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>) -> Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>
                                                            + Send
                                                            + Sync
                                                            + 'static,
                                                    > = Box::new(
                                                        move |__u_eta_0: Decoder<Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>>| -> Decoder<Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(bool) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(i64) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(String) -> Box<dyn FnOnce(bool) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static> + Send + 'static>> {
                                                            decode_pipeline_required(
                                                                __u_cap_0.clone(),
                                                                __u_cap_1.clone(),
                                                                __u_eta_0,
                                                            )
                                                        },
                                                    );
                                                    __ipe_fn
                                                }
                                            })
                                        })(
                                            decode_succeed(ipe_runtime::json::curry10(crate::main_Server)),
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        ),
    )
}

pub(crate) fn main_toml() -> String {
    let _ipe_recursion_guard = crate::recursion_guard();
    static CELL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        string_join("\n".to_string(), vec![
            "host = \"db.internal\"".to_string(),
            "port = 5432".to_string(),
            "workers = 8".to_string(),
            "tls = true".to_string(),
            "timeout = 30".to_string(),
            "region = \"sa-east\"".to_string(),
            "zone = \"b\"".to_string(),
        ])
    })
    .clone()
}

pub(crate) fn main_yaml() -> String {
    let _ipe_recursion_guard = crate::recursion_guard();
    static CELL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        string_join("\n".to_string(), vec![
            "host: cache.internal".to_string(),
            "port: 6379".to_string(),
            "tls: false".to_string(),
            "logLevel: warn".to_string(),
            "timeout: 5".to_string(),
            "retries: 1".to_string(),
            "region: us-west".to_string(),
            "zone: a".to_string(),
            "debug: true".to_string(),
        ])
    })
    .clone()
}

pub(crate) fn main_json() -> String {
    let _ipe_recursion_guard = crate::recursion_guard();
    static CELL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        "{ \"host\": \"api.internal\", \"port\": 8443, \"tls\": true, \"timeout\": 10, \"region\": \"eu-central\", \"zone\": \"c\" }".to_string()
    })
    .clone()
}

pub(crate) fn main_missing_zone() -> String {
    let _ipe_recursion_guard = crate::recursion_guard();
    static CELL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        string_join("\n".to_string(), vec![
            "host = \"db.internal\"".to_string(),
            "port = 5432".to_string(),
            "tls = true".to_string(),
            "timeout = 30".to_string(),
            "region = \"sa-east\"".to_string(),
        ])
    })
    .clone()
}

pub(crate) fn main_describe(
    s: RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone,
) -> String {
    let _ipe_recursion_guard = crate::recursion_guard();
    string_join(" ".to_string(), vec![
        format!(
            "{}{}",
            (s.clone()).host.clone(),
            format!("{}{}", ":".to_string(), string_from_int((s.clone()).port))
        ),
        format!(
            "{}{}",
            "workers=".to_string(),
            string_from_int((s.clone()).workers)
        ),
        format!(
            "{}{}",
            "tls=".to_string(),
            crate::main_on_off((s.clone()).tls)
        ),
        format!("{}{}", "log=".to_string(), (s.clone()).logLevel.clone()),
        format!(
            "{}{}",
            "timeout=".to_string(),
            string_from_int((s.clone()).timeout)
        ),
        format!(
            "{}{}",
            "retries=".to_string(),
            string_from_int((s.clone()).retries)
        ),
        format!(
            "{}{}",
            (s.clone()).region.clone(),
            format!("{}{}", "/".to_string(), (s.clone()).zone.clone())
        ),
        format!("{}{}", "debug=".to_string(), crate::main_on_off((s).debug)),
    ])
}

pub(crate) fn main_on_off(b: bool) -> String {
    let _ipe_recursion_guard = crate::recursion_guard();
    (if b {
        "on".to_string()
    } else {
        "off".to_string()
    })
}

pub(crate) fn main_report(
    label: String,
    decoded: IpeResult<ipe_runtime::error::IpeError, RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone>,
) -> String {
    let _ipe_recursion_guard = crate::recursion_guard();
    match decoded {
        IpeResult::Ok(s) => format!(
            "{}{}",
            label,
            format!("{}{}", ": ".to_string(), crate::main_describe(s))
        ),
        IpeResult::Err(e) => format!(
            "{}{}",
            label,
            format!("{}{}", ": ".to_string(), crate::user_ipe_error_to_string(e))
        ),
    }
}

pub(crate) fn ipe_main() -> IpeTask<()> {
    let _ipe_recursion_guard = crate::recursion_guard();
    task_and_then(
        io_println(crate::main_report(
            "toml".to_string(),
            config_decode_toml(crate::main_toml(), crate::main_server_decoder()),
        )),
        Box::new(move |_| {
            task_and_then(
                io_println(crate::main_report(
                    "yaml".to_string(),
                    config_decode_yaml(crate::main_yaml(), crate::main_server_decoder()),
                )),
                Box::new(move |_| {
                    task_and_then(
                        io_println(crate::main_report(
                            "json".to_string(),
                            config_decode_json(crate::main_json(), crate::main_server_decoder()),
                        )),
                        Box::new(move |_| {
                            io_println(crate::main_report(
                                "missing".to_string(),
                                config_decode_toml(
                                    crate::main_missing_zone(),
                                    crate::main_server_decoder(),
                                ),
                            ))
                        }),
                    )
                }),
            )
        }),
    )
}

pub(crate) fn main_Server(
    host: String,
    port: i64,
    workers: i64,
    tls: bool,
    logLevel: String,
    timeout: i64,
    retries: i64,
    region: String,
    zone: String,
    debug: bool,
) -> RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone {
    let _ipe_recursion_guard = crate::recursion_guard();
    RecDebugHostLogLevelPortRegionRetriesTimeoutTlsWorkersZone {
        debug: debug,
        host: host,
        logLevel: logLevel,
        port: port,
        region: region,
        retries: retries,
        timeout: timeout,
        tls: tls,
        workers: workers,
        zone: zone,
    }
}
