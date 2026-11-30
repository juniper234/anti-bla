# REA compatibility observations for v0.2 development

Both source revisions identify themselves as REA 6.8.0. Anti-BLA's static bridge checks the contracts from a specific build. On 29 November 2026, a separate compile of the second revision produced a different output schema for one of the five tools in the JavaScript profile.

| Compared surface | Result |
| --- | --- |
| Input schema, family and declared effects | Identical for all five tools |
| Output schema for `analyze_javascript_application`, `trace_application_feature`, `trace_javascript_semantics` and `get_evidence_bundle` | Identical |
| Output schema for `inspect_analysis_view` | The second revision adds `versioned-framework` and `flattened-framework` to the Apple bundle resource-root layout enum. The output schema identifier changes accordingly. |

The comparison used the second revision's locked dependencies, installed with lifecycle scripts disabled, and its production TypeScript configuration under Node.js 24.22.1 on Windows x64. For each revision, the five-tool map includes the full input and output schemas, tool families and declared effects. A fresh projection from the existing primary build reproduced the recorded 829,045-byte map's SHA-256. [Primary revision](https://github.com/morluto/rea/commit/317bf3fe235e655b2d752d3be261cc0da7d00f2b) · [Second revision](https://github.com/morluto/rea/commit/cd878ad57d3e27e835d0db533c9603b24ae8607a)

| SHA-256 of the canonical five-tool schema map | Digest |
| --- | --- |
| Primary revision | `0a730e62474de5217503ad65cbd3da53748713f77d540f861673e7f2fdfdccb9` |
| Second revision | `6f976c315b676a9f509671cd390d8875128d74ffcdc8af7fb2d114158112931b` |

After compilation, both catalog generators and the runtime bundler completed. A linked, in-memory MCP client requested the tool list with the bridge's three families enabled and compact input schemas. With output schemas omitted from discovery, all 50 advertised tools matched the primary revision's recorded list, with SHA-256 `ecf054604653a4cef27fb052461ecd7bce99053ac55abbd74eeef5e63ceed721`. This explains how discovery can match even when a full output schema changes.

Two file inventories of the second build yielded the same manifest SHA-256, `39064c70e89ad981b629927d38b65ea8a89415839e1efe0b50827d2db2ce9354`. The manifest covers 28,167 files in this build. Its optional `skills` directory was absent. Any build that includes that directory needs its own inventory.

The in-memory comparison issued no analysis calls. Separate-process discovery, behavior on the JavaScript fixtures, cancellation and descendant cleanup still require a qualified execution environment for each build. The v0.2 release gate remains open.
