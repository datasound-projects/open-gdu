# Open-GDU 0.8.0 simplification audit

- **shrink:** Consolidate the three signed storage-size formatters into [signed_size](../src/model.rs). All callers display the same sign, unit and bounded magnitude.
- **delete:** Remove the forwarding methods for the file row count, history dialog and developer storage page. Their callers can use the row list and page functions directly. [views.rs](../src/views.rs) · [intelligence_view.rs](../src/intelligence_view.rs)
- **shrink:** Combine the parallel scan-access label and color matches in [views.rs](../src/views.rs). One status match supplies both the footer and the access dialog.
- **yagni:** Remove the forwarding Finder-review method. Ordinary selections and basket selections can use the same validated review entry point. [app.rs](../src/app.rs)

net: -49 lines, -0 deps possible.

## 0.10.0 local candidate

- **delete:** Remove both workspace catalog forwarding methods. Call the catalog directly. [intelligence_view.rs](../src/intelligence_view.rs)
- **shrink:** Share the AI tool-call ID validator across the storage and case-specific decoders. [mod.rs](../src/assistant/mod.rs)
- **shrink:** Reuse the path and folder policy check during identity revalidation. Both current and saved settings are checked. [operations.rs](../src/operations.rs)

net: -24 lines, -0 deps possible.

## 0.10.0 pre-distribution review

Locations refer to the candidate before remediation.

- shrink: src/views.rs:2780 — Share the Applications list and detail render calls across the two window layouts.
- delete: src/app.rs:1542 — Pass the requested removal method directly to duplicate review.
- delete: src/workspace/docker.rs:16 — Read Docker counts directly from their resource lists.

net: -18 lines possible.

## 0.10.0 pre-distribution repository audit

- shrink: src/workspace/catalog.rs:114 — Store each built-in provider as the name and module pair already returned by the catalog. Preserve provider IDs and ordering.
- shrink: src/rescue.rs:324 — Share the checked non-keeper lookup across Rescue, duplicate selection and cleanup approval.
- shrink: src/security_view.rs:998 — Use one network-check predicate for the network and system sections.

net: -108 lines, -0 deps possible.

The correctness pass also found two cases requiring regression coverage. Verified cleanup intent must survive until final approval, including inside a selected folder. Packaging must validate the exact executable and helper staged for distribution when another build can replace the source binary.

### Remediation and verification

All six simplifications were applied. Cleanup now retains the path and fingerprint of each explicitly verified copy through approval. A missing report, new keeper or changed identity stops the operation, including when a selected folder covers the copy.

The packager now validates the staged files. A separate distribution check found that the signing scripts passed a literal Developer ID rule as a filename. Both scripts now pass the rule as an expression. The regression test distinguishes an unsatisfied signature requirement from an invalid rule. The same rule accepted a signed reference application on this Mac. Full test results and outstanding distribution checks are recorded in [Validation](VALIDATION.md).
