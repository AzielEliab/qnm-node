import { parseStrictJson, StrictJsonError } from "../../vendor/aznet-contract/lib/spine.mjs";
import { readFileSync } from "node:fs";

const cases = JSON.parse(readFileSync(process.argv[2], "utf8"));
const out = [];
for (const row of cases) {
  try {
    parseStrictJson(row.text);
    out.push({ name: row.name, ok: true, code: "" });
  } catch (err) {
    out.push({
      name: row.name,
      ok: false,
      code: err instanceof StrictJsonError ? err.code : "MALFORMED_JSON",
    });
  }
}
process.stdout.write(JSON.stringify(out));
