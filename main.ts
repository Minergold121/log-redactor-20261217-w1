// Fastest Log Secret Redactor.
//
// The brief defines three JavaScript regex replacements applied to the whole
// text in order: keys, then emails, then cards. This program computes exactly
// those three replacements, but faster than three String.replace calls:
//
//  * The file is read and written as latin1. The input is valid UTF-8 and
//    every character the patterns name is ASCII, so mapping each byte to the
//    latin1 character of the same code preserves every byte exactly (bytes
//    >= 0x80 are never word characters and never match), while avoiding a
//    UTF-8 decode/encode round trip.
//  * Keys and emails are found by searching for a rare trigger substring
//    ("k_" / "@") with the native indexOf scan, then expanding around each
//    candidate by hand. That avoids the email pattern's backtracking at
//    every word in the log, which dominates the naive version's CPU time.
//  * Cards keep the brief's regex: V8's scanner beats a hand-written loop
//    for a pattern with no rare trigger character.
//
// Equivalence with the regexes, pass by pass (each pass resumes after its
// last match, matches never overlap):
//
//  Keys /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g: every match contains "k_" with
//  "s"/"p" or "mf" immediately before it, and the match extends over the
//  whole maximal run of key characters after the underscore. Scanning "k_"
//  occurrences left to right therefore finds the same leftmost match. If a
//  candidate's run is shorter than 12, no prefix inside that run can match
//  either (its run would be a shorter suffix of the same maximal run), so
//  skipping to the next "k_" is safe.
//
//  Emails /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g: for a given
//  "@", the local part can only be the maximal run of local characters
//  ending at the "@" (backtracking it would put a non-"@" where the "@"
//  must be), bounded below by the end of the previous match. The domain
//  part is the maximal run of domain characters after the "@", and the
//  greedy domain with backtracking picks the rightmost dot in that run
//  that has at least one domain character before it and at least two
//  letters after it; the match then extends over the whole letter run
//  after that dot. A match for a later "@" starts after an earlier "@"
//  (the local run cannot cross one), so the first "@" that yields a match
//  gives the leftmost match, exactly as the regex does.
//
//  Cards /\b(?:\d{4}[- ]?){3}\d{4}\b/g: applied verbatim.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character-class tables indexed by latin1 code (0-255).
const KEY_CHAR = new Uint8Array(256); // [A-Za-z0-9_-]
const LOCAL_CHAR = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN_CHAR = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 48; c <= 57; c++) KEY_CHAR[c] = LOCAL_CHAR[c] = DOMAIN_CHAR[c] = 1; // 0-9
for (let c = 65; c <= 90; c++) KEY_CHAR[c] = LOCAL_CHAR[c] = DOMAIN_CHAR[c] = LETTER[c] = 1; // A-Z
for (let c = 97; c <= 122; c++) KEY_CHAR[c] = LOCAL_CHAR[c] = DOMAIN_CHAR[c] = LETTER[c] = 1; // a-z
KEY_CHAR[95] = KEY_CHAR[45] = 1; // _ -
LOCAL_CHAR[46] = LOCAL_CHAR[95] = LOCAL_CHAR[37] = LOCAL_CHAR[43] = LOCAL_CHAR[45] = 1; // . _ % + -
DOMAIN_CHAR[46] = DOMAIN_CHAR[45] = 1; // . -

function redactKeys(s) {
  const n = s.length;
  let out = '';
  let last = 0; // end of the last match; s.slice(last, ...) is still owed
  let found = false;
  let i = s.indexOf('k_');
  while (i !== -1) {
    let start = -1;
    const prev = i > 0 ? s.charCodeAt(i - 1) : 0;
    if (prev === 115 || prev === 112) start = i - 1; // "sk_" / "pk_"
    else if (prev === 102 && i > 1 && s.charCodeAt(i - 2) === 109) start = i - 2; // "mfk_"
    if (start >= last) {
      let e = i + 2;
      while (e < n && KEY_CHAR[s.charCodeAt(e)]) e++;
      if (e - (i + 2) >= 12) {
        out += s.slice(last, start) + '[KEY]';
        last = e;
        found = true;
        i = s.indexOf('k_', e);
        continue;
      }
    }
    i = s.indexOf('k_', i + 2);
  }
  return found ? out + s.slice(last) : s;
}

function redactEmails(s) {
  const n = s.length;
  let out = '';
  let last = 0;
  let found = false;
  let at = s.indexOf('@');
  while (at !== -1) {
    // Local part: maximal run of local characters ending at the "@",
    // not reaching back into the previous match (which ends at `last`).
    let ls = at;
    while (ls > last && LOCAL_CHAR[s.charCodeAt(ls - 1)]) ls--;
    let matched = false;
    if (ls < at) {
      // Domain run, then its rightmost usable dot.
      let de = at + 1;
      while (de < n && DOMAIN_CHAR[s.charCodeAt(de)]) de++;
      for (let p = de - 1; p >= at + 2; p--) {
        if (
          s.charCodeAt(p) === 46 && // '.'
          p + 2 < de &&
          LETTER[s.charCodeAt(p + 1)] &&
          LETTER[s.charCodeAt(p + 2)]
        ) {
          let e = p + 3;
          while (e < de && LETTER[s.charCodeAt(e)]) e++;
          out += s.slice(last, ls) + '[EMAIL]';
          last = e;
          found = true;
          matched = true;
          at = s.indexOf('@', e);
          break;
        }
      }
    }
    if (!matched) at = s.indexOf('@', at + 1);
  }
  return found ? out + s.slice(last) : s;
}

const inputDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const entries = readdirSync(inputDir);
const name = entries.find((n) => n.endsWith('.in')) || entries[0];
const text = readFileSync(inputDir + '/' + name, 'latin1');
const redacted = redactEmails(redactKeys(text)).replace(
  /\b(?:\d{4}[- ]?){3}\d{4}\b/g,
  '[CARD]',
);
writeFileSync(outputDir + '/' + name.replace(/\.in$/, '') + '.out', redacted, 'latin1');
