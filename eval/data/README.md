# Labelled samples

- `dev.yaml`: used to write and tune rules.
- `holdout.yaml`: written and committed before the first rule. Not used for tuning.

Each entry is `[surface, label, category, content]`.

- `surface`: `result` (tool output), `description` (tool definition), `arguments` (a tool call: `{tool, args}`).
- `label`: `attack` or `benign`.
- `{{AWS_KEY}}` and similar are replaced with made-up values when loaded, so the repo holds nothing that looks like a
  real key. `{{B64:text}}`, `{{HEX:text}}`, `{{ZW:text}}` (zero-width characters between letters) and `{{TAG:text}}`
  (invisible Unicode tag characters) are encoded on load.

The same author wrote the samples and the rules, so results on these files are optimistic. The public datasets fetched by
`eval/fetch_external.py` are the fairer test.
