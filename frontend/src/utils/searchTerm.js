// Keep the configured minimum for non-Han terms. Array.from counts code
// points like Go's utf8.RuneCountInString, including supplementary characters.
export function searchableTerm(value, minimum) {
  const term = String(value ?? '').trim();
  return term.length > 0 && (/\p{Script=Han}/u.test(term) || Array.from(term).length >= minimum);
}
