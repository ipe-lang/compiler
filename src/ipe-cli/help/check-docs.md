Check that every exposed value and type of a project's modules has a doc comment.

```
ipe check docs [<path>]
```

## Arguments

- `[<path>]` — a project directory (default: the current directory)

## Notes

- The standard library is exempt.
- Each missing comment is listed as `Module.name`, and the exit status is non-zero.
- There is no `--fix`: a doc comment is written by a person.
