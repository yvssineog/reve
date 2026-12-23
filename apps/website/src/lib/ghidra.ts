// rêve and Ghidra 12.2 on the same programs, measured with the scripts in scripts/parity.

// Seconds, from benchmark.py at a1c03e6. `age` is in its list too, but headless Ghidra stops there with
// a StackOverflowError.
export const races = [
  { name: "sshd", reve: 2.9, ghidra: 15.3 },
  { name: "nginx", reve: 2.7, ghidra: 21.3 },
  { name: "sleigh", reve: 1.4, ghidra: 21.4 },
  { name: "libssl", reve: 2.0, ghidra: 25.3 },
  { name: "sqlite", reve: 6.3, ghidra: 27.5 },
  { name: "busybox", reve: 12.3, ghidra: 45.3 },
  { name: "decompile", reve: 3.2, ghidra: 53.7 },
  { name: "libcrypto", reve: 11.2, ghidra: 69.1 },
  { name: "rg", reve: 15.1, ghidra: 94.8 },
]
export const axis = [0, 25, 50, 75, 100]
export const total = { reve: 57, ghidra: 374 }
export const factor = 6.5
export const decompiled = { done: "51,263", all: "51,265" }
export const conditions =
  "Time from start to exit, best of three runs each, taking turns, on December 23, 2026. Apple M2 Pro with 10 cores, macOS 26.4, other apps open. Ghidra runs headless with its default settings, and stops with an error on a tenth program, age, which is left out."

// From compare.py, over every function of those programs.
export const functions = { ghidra: "39,919", found: "39,893", more: "11,372" }
export const agreement = [
  { label: "Functions found", share: 99.9 },
  { label: "Same name", share: 99.7 },
  { label: "Same “never returns”", share: 99.6 },
  { label: "Same calling convention", share: 88.2 },
  { label: "Same size", share: 88.1 },
]
