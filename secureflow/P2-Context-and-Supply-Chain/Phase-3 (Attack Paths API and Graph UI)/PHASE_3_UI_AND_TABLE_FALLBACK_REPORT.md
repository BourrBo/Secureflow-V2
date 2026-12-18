# Graph UI and table fallback

The P2 component uses the existing route. Graph and table share the same API request, row order, filters, pagination, detail state and path results. The table has identifying headers and a caption, and relationship evidence opens with the keyboard. An evidence label is visible on relationship cards and in the table. The same package links, observation and provenance appear in both modes.

Empty, partial, missing upstream context, API failures, denied requests and unsupported outgoing dependencies are observable. The browser used an actual authenticated fixture, with an intercepted 403 only for the denied-state rendering check. Live cross-user denial was separately verified directly at the API. The original native route remains usable when P2 is disabled. Screens show current synthetic application behavior. [Table screen](PHASE_3_EVIDENCE/after-browser-enabled-table.png) · [Partial screen](PHASE_3_EVIDENCE/after-browser-enabled-partial.png)
