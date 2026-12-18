// Common TypeScript source for both tsc and the AssemblyScript guest.
// The immutable public corpus is checked against tests/fixtures/papers.tsv.
export const corpus =
  "p001\tA portable agent runtime\np002\tEncrypted search\np003\tDistributed search for agents\n";

// Match the reference guest's Unicode White_Space trim, including NEL and
// excluding the byte order mark. The public corpus contains only ASCII.
const whitespace = "\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000";

function searchTerm(input: string): string {
  let start = 0;
  let end = input.length;
  while (start < end && whitespace.includes(input.charAt(start))) start++;
  while (end > start && whitespace.includes(input.charAt(end - 1))) end--;
  if (end - start > corpus.length) return "";
  for (let i = start; i < end; i++) {
    if (input.charCodeAt(i) > 127) return "";
  }
  return input.slice(start, end).toLowerCase();
}

// A null return means unsupported. The empty string is a present empty reply.
export function lookup(route: string, input: string): string | null {
  if (route !== "document" && route !== "search") return null;
  const term = route === "search" ? searchTerm(input) : "";
  let matches = "";
  let begin = 0;
  while (begin < corpus.length) {
    const tab = corpus.indexOf("\t", begin);
    const end = corpus.indexOf("\n", tab);
    if (tab < begin || end <= tab) return null;
    const id = corpus.slice(begin, tab);
    const title = corpus.slice(tab + 1, end);
    if (route === "document" && id === input) return title;
    if (term.length > 0 && title.toLowerCase().includes(term)) {
      if (matches.length > 0) matches += "\n";
      matches += id;
    }
    begin = end + 1;
  }
  return route === "document" ? null : matches;
}
