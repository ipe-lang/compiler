# Constructs

One page per language construct — the syntactic forms of Ipê, such as `case`
and `do`. Each page is embedded into the compiler and resolved by
`ipe doc <construct>` (for example `ipe doc case`).

Adding a construct page takes only a new `docs/constructs/<name>.md`: the
compiler embeds this directory at build time and indexes every page in it, so
`ipe doc <name>` and the HTML site pick the page up with no table to edit.
