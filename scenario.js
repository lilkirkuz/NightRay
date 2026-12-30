// Fixed grammar, no code evaluation, loops, imports or user-defined functions.
// Only the built-in service flags are readable and writable.
const { services } = require("./engine");
function evaluate(input, enabled) {
  if (typeof input !== "string" || input.length > 4096) throw Error();
  const lines = input.trim().split(/\r?\n/);
  if (lines.length > 64) throw Error();
  const out = { ...enabled };
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m =
      /^(?:IF "([^"]{1,40})" (ON|OFF) THEN )?SET "([^"]{1,40})" (ON|OFF)$/.exec(
        line,
      );
    if (
      !m ||
      !Object.hasOwn(services, m[3]) ||
      (m[1] && !Object.hasOwn(services, m[1]))
    )
      throw Error();
    if (!m[1] || !!out[m[1]] === (m[2] === "ON")) out[m[3]] = m[4] === "ON";
  }
  return Object.keys(services)
    .filter((k) => !!enabled[k] !== !!out[k])
    .map((k) => [k, out[k]]);
}
module.exports = { evaluate };
