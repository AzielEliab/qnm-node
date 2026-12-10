import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));

function files(dir) {
  const found = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) found.push(...files(path));
    else found.push(path);
  }
  return found;
}

test("contract text avoids the banned status words", () => {
  const banned = ["li" + "ve", "immut" + "able", "sign" + "ed"];
  const hits = [];
  for (const path of files(root)) {
    const text = readFileSync(path, "utf8");
    for (const word of banned) {
      if (new RegExp(`\\b${word}\\b`, "i").test(text)) hits.push(path);
    }
  }
  assert.deepEqual(hits, []);
});
