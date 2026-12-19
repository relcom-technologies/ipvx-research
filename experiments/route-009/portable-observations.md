# ROUTE-009 portable build observations

## Workflow syntax before integration

The first local YAML parse of the proposed workflow stopped at line
249, column 65. The workflow file had SHA-256
`a6bbfb2158dbf9e61214afdd64bc0ffce10ffed06f1dcae1b4652cc846e9aaec`.
The unquoted run command contained `--only-binary=:all:` followed by
a space. No integration commands ran in this check. The module and
CPU comparisons use their own committed procedures.

Prediction before retrying the parse: a YAML block scalar will preserve
the same pip command as a string and both comparison steps will remain
available under `route-009-links`. Test the parse before extracting
the commands for local execution.

The second parse retained the pip arguments and both steps. The local
comparison used an already installed Zig 0.14.1 executable. The two
steps passed in a temporary tree combining `0fcc286404705c1e2363762c9bb062c336835be6`
and `fba00b2178e90cd78619f7ec8af35d0b5f8cfe3d`. The example built twice
with fresh caches. Both outputs matched the host C and Go results and
passed the reviewer. Installing the pinned Linux wheel in Actions is
a separate check.
