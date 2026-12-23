// What brand/screenshot.webp shows: Ghidra's own `decompile` binary open at `main`.
// Every row here is transcribed from that screenshot; nothing is added.

export type Tone =
  | "fg"
  | "fg3"
  | "fg4"
  | "mnemonic"
  | "symbol"
  | "number"
  | "external"

export type Token = [text: string, tone: Tone]

export type ListingRow =
  | { kind: "insn"; address: string; bytes: string; mnemonic: string; operands: Token[] }
  | { kind: "label"; name: string }
  | { kind: "gap" }

const op = (text: string): Token[] => [[text, "fg"]]
const sym = (text: string): Token[] => [[text, "symbol"]]

export const listing: ListingRow[] = [
  { kind: "insn", address: "004237dd", bytes: "48 83 c4 20", mnemonic: "ADD", operands: op("RSP, 0x20") },
  { kind: "insn", address: "004237e1", bytes: "5b", mnemonic: "POP", operands: op("RBX") },
  { kind: "insn", address: "004237e2", bytes: "c3", mnemonic: "RET", operands: [] },
  { kind: "gap" },
  { kind: "label", name: "_GLOBAL__sub_I_ELEM_COMMAND_ISNAMEUSED" },
  { kind: "insn", address: "00423880", bytes: "e9 fb f9 ff…", mnemonic: "JMP", operands: sym("__static_initialization_and_d…") },
  { kind: "gap" },
  { kind: "label", name: "main" },
  { kind: "insn", address: "00423890", bytes: "48 83 ec 08", mnemonic: "SUB", operands: op("RSP, 0x8") },
  { kind: "insn", address: "00423894", bytes: "be 90 d8 4d…", mnemonic: "MOV", operands: op("ESI, 0x4dd890") },
  { kind: "insn", address: "00423899", bytes: "bf 0b 00 00…", mnemonic: "MOV", operands: op("EDI, 0xb") },
  { kind: "insn", address: "0042389e", bytes: "e8 5d 01 fe…", mnemonic: "CALL", operands: sym("signal") },
  { kind: "insn", address: "004238a3", bytes: "e8 c8 15 0e…", mnemonic: "CALL", operands: sym("initialize") },
  { kind: "insn", address: "004238a8", bytes: "e8 d3 16 0e…", mnemonic: "CALL", operands: sym("initialize") },
  { kind: "insn", address: "004238ad", bytes: "e8 fe 10 03…", mnemonic: "CALL", operands: sym("initializeAll") },
  { kind: "insn", address: "004238b2", bytes: "66 0f 1f 44…", mnemonic: "NOP", operands: op("word ptr [RAX + RAX*0x1]") },
  { kind: "insn", address: "004238b8", bytes: "be 60 8c 86…", mnemonic: "MOV", operands: op("ESI, 0x868c60") },
  { kind: "insn", address: "004238bd", bytes: "bf 80 8d 86…", mnemonic: "MOV", operands: op("EDI, 0x868d80") },
  { kind: "insn", address: "004238c2", bytes: "e8 c9 af 0b…", mnemonic: "CALL", operands: sym("readCommand") },
  { kind: "insn", address: "004238c7", bytes: "85 c0", mnemonic: "TEST", operands: op("EAX, EAX") },
  { kind: "insn", address: "004238c9", bytes: "74 ed", mnemonic: "JZ", operands: op("0x004238b8") },
  { kind: "insn", address: "004238cb", bytes: "e8 40 a5 0b…", mnemonic: "CALL", operands: sym("shutDown") },
  { kind: "insn", address: "004238d0", bytes: "31 c0", mnemonic: "XOR", operands: op("EAX, EAX") },
  { kind: "insn", address: "004238d2", bytes: "48 83 c4 08", mnemonic: "ADD", operands: op("RSP, 0x8") },
]

const ns = (name: string): Token[] => [["ghidra", "external"], ["::", "fg3"], [name, "external"], ["::", "fg3"]]

// The screenshot cuts the readCommand line at the pane's edge; it stays cut here.
export const decompile: Token[][] = [
  [["undefined8 ", "fg"], ["main", "symbol"], ["(", "fg"], ["void", "mnemonic"], [")", "fg"]],
  [],
  [["{", "fg"]],
  [["  int iVar1;", "fg"]],
  [],
  [["  ", "fg"], ["signal", "symbol"], ["(", "fg"], ["0xb", "number"], [",", "fg"], ["ghidra", "external"], ["::", "fg3"], ["segvHandler", "symbol"], [");", "fg"]],
  [["  ", "fg"], ...ns("AttributeId"), ["initialize", "symbol"], ["();", "fg"]],
  [["  ", "fg"], ...ns("ElementId"), ["initialize", "symbol"], ["();", "fg"]],
  [["  ", "fg"], ...ns("CapabilityPoint"), ["initializeAll", "symbol"], ["();", "fg"]],
  [["  ", "fg"], ["do", "mnemonic"], [" {", "fg"]],
  [["    iVar1 = ", "fg"], ...ns("GhidraCapability"), ["readCommand", "symbol"], ["((istream *)", "fg"], ["std", "external"], ["::", "fg3"], ["cin", "symbol"], [",(ostream *", "fg"]],
  [["  } ", "fg"], ["while", "mnemonic"], [" (iVar1 == ", "fg"], ["0", "number"], [");", "fg"]],
  [["  ", "fg"], ...ns("GhidraCapability"), ["shutDown", "symbol"], ["();", "fg"]],
  [["  ", "fg"], ["return", "mnemonic"], [" ", "fg"], ["0", "number"], [";", "fg"]],
  [["}", "fg"]],
]

// Which decompile lines each of main's instructions became: argument setup and its call
// become the call's line, the test and branch the loop condition. The prologue,
// alignment padding and epilogue became none.
export const became: Record<string, number[]> = {
  "00423894": [5],
  "00423899": [5],
  "0042389e": [5],
  "004238a3": [6],
  "004238a8": [7],
  "004238ad": [8],
  "004238b8": [10],
  "004238bd": [10],
  "004238c2": [10],
  "004238c7": [11],
  "004238c9": [11],
  "004238cb": [12],
  "004238d0": [13],
}

// main's own 71 bytes, 0x423890 to 0x4238d7, read from the same binary.
export const main =
  "48 83 ec 08 be 90 d8 4d 00 bf 0b 00 00 00 e8 5d 01 fe ff e8 c8 15 0e 00 e8 d3 16 0e 00 e8 fe 10 03 00 66 0f 1f 44 00 00 be 60 8c 86 00 bf 80 8d 86 00 e8 c9 af 0b 00 85 c0 74 ed e8 40 a5 0b 00 31 c0 48 83 c4 08 c3"

export const symbols: { name: string; address: string }[] = [
  { name: "loadParameters", address: "569f60" },
  { name: "loadParameters", address: "4de6c0" },
  { name: "loadParameters", address: "4de670" },
  { name: "loadParameters", address: "4dea60" },
  { name: "localExtensionType", address: "454e10" },
  { name: "localHash", address: "566640" },
  { name: "localHash", address: "566b40" },
  { name: "locale", address: "8703b8" },
  { name: "locale", address: "403d90" },
  { name: "loneDescend", address: "5b3330" },
  { name: "longestFit", address: "430150" },
  { name: "lookForBadJumpTa…", address: "469800" },
  { name: "lookForFuncParam…", address: "474dc0" },
  { name: "lookupEffect", address: "4b48c0" },
  { name: "lookupRecord", address: "4b4a60" },
  { name: "main", address: "423890" },
]

export const functions: { name: string; location: string; signature: string }[] = [
  { name: "_GLOBAL__sub_I_ATTRIB_CUSTOM", location: "00423080", signature: "void ghidra::_GLOBAL__sub_I_ATTRIB_CUSTOM(void);" },
  { name: "_GLOBAL__sub_I_ATTRIB_NOCODE", location: "00423090", signature: "void ghidra::_GLOBAL__sub_I_ATTRIB_NOCODE(void);" },
  { name: "__static_initialization_and_d…", location: "00423280", signature: "void __static_initialization_and_destruction_0(int param_1,int param_2);" },
  { name: "_GLOBAL__sub_I_ELEM_COMMAND_I…", location: "00423880", signature: "void ghidra::_GLOBAL__sub_I_ELEM_COMMAND_ISNAMEUSED(void);" },
  { name: "main", location: "00423890", signature: "undefined8 main(void);" },
]

export const status = ["decompile", "x86:LE:64:default", "9504 functions"]

export const tone: Record<Tone, string> = {
  fg: "text-syn-fg",
  fg3: "text-syn-fg-3",
  fg4: "text-syn-fg-4",
  mnemonic: "text-syn-mnemonic",
  symbol: "text-syn-symbol",
  number: "text-syn-number",
  external: "text-syn-external",
}
