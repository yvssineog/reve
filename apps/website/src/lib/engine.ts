// What the article at /how-it-works/ says about the engine.

export const owners = { reve: "rêve", ghidra: "Ghidra" }
export type Owner = keyof typeof owners

// Lines without tests. Ghidra's are the 82 files that engine/decompiler/build.rs compiles, with their headers.
export const folders = [
  { path: "engine/model", job: "The types that every layer shares", owner: "rêve", count: 712 },
  { path: "engine/analysis", job: "Finds functions, calls, switches and strings", owner: "rêve", count: 7366 },
  { path: "engine/decompiler", job: "Runs the workers and keeps your edits", owner: "rêve", count: 3966 },
  { path: "apps/desktop", job: "Shows the program", owner: "rêve", count: 6998 },
  { path: "Decompiler/src", job: "SLEIGH and the decompiler, in C++", owner: "Ghidra", count: 157945 },
]

export const passes = [
  { question: "Which instructions belong to it?", file: "control_flow.rs" },
  { question: "Which values do its registers and stack hold?", file: "constants.rs" },
  { question: "Where do its switches lead?", file: "switches.rs" },
  { question: "What are its parameters?", file: "signatures.rs" },
  { question: "What does it call, read and write?", file: "references.rs" },
  { question: "Which text does it use?", file: "strings.rs" },
]

export const facts = [
  { told: "This function never returns", shows: "Nothing after a call to it" },
  { told: "Text starts at this address", shows: "The text, not a number" },
  { told: "This jump goes to another function", shows: "A call, not a copy of that function" },
  { told: "This switch has these cases", shows: "A switch, not a jump to somewhere unknown" },
  { told: "Names and types, where they are known", shows: "Named calls with typed arguments" },
]

// Seconds over the nine programs of lib/ghidra.ts, on the same day, engine and Mac. `processor` adds up all cores.
export const work = {
  analysis: { elapsed: 3.8, processor: 7.9, cores: 2.3 },
  decompilation: { processor: 352, cores: 6.6 },
  ghidra: { processor: 881, cores: 2.2, longestAnalyzer: 17, aroundAnalysis: 6 },
  firstFunction: { fastest: 0.1, slowest: 2 },
}
