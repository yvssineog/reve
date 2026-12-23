// Shown on the page and given to search engines as structured data.
export const questions = [
  {
    question: "What can it open?",
    answer: "Linux ELF binaries for x86-64. Windows PE files may follow.",
  },
  {
    question: "Do I need Ghidra or Java?",
    answer:
      "No. A script downloads the Ghidra 12.2 release once, checks its SHA-256 and keeps only the C++ decompiler and the x86 specifications, about 11 MB.",
  },
  {
    question: "Is rêve part of Ghidra?",
    answer:
      "No. rêve is an independent project that uses Ghidra’s open-source decompiler. The analysis and the app are its own.",
  },
  {
    question: "Where does my work go?",
    answer:
      "Names, comments and bookmarks are saved on your computer, one file per binary. The binary itself is never changed.",
  },
  {
    question: "Is there a download?",
    answer: "Not yet. For now you build it from source, which takes four commands.",
  },
  {
    question: "Which systems does it run on?",
    answer: "macOS and Linux. The decompiler is not built on Windows yet.",
  },
]
