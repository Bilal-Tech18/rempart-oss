import { readFileSync } from "node:fs";
import { compare, summary, type Report } from "./score.js";

const [before, after] = process.argv.slice(2);
if (!before || !after) throw new Error("usage : npm run bench:compare -- <avant/report.json> <après/report.json>");
const read = (p: string): Report => JSON.parse(readFileSync(p, "utf8")) as Report;
const a = read(before), b = read(after), { decision, why } = compare(a, b);
console.log(`AVANT\n${summary(a.checks)}\n\nAPRÈS\n${summary(b.checks)}\n\n${why.map((w) => `- ${w}`).join("\n")}\n\nDécision : ${decision}`);
process.exitCode = decision === "accepter" ? 0 : 1;
