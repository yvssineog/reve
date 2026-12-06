import { useEffect, useRef, useState, type KeyboardEvent } from "react"
import {
  ArrowRightIcon,
  BracketsCurlyIcon,
  CaretLeftIcon,
  CaretRightIcon,
  CpuIcon,
  MagnifyingGlassIcon,
  MoonIcon,
  SidebarSimpleIcon,
  SunIcon,
} from "@phosphor-icons/react"
import { cn } from "@/lib/utils"
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion"
import { buttonVariants } from "@/components/ui/button"
import { Kbd, KbdGroup } from "@/components/ui/kbd"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { readme } from "@/lib/links"
import { became, decompile, listing, status, tone, type Token } from "@/lib/program"

const instructions = listing.flatMap((row) => (row.kind === "insn" ? [row.address] : []))
const tour = instructions.slice(instructions.indexOf("00423890"))
const firstInstruction = (line: number) =>
  tour.find((address) => became[address]?.includes(line))

const actions = [
  {
    title: "Step through the listing.",
    body: (
      <>
        <KbdGroup><Kbd>↑</Kbd><Kbd>↓</Kbd></KbdGroup> or <KbdGroup><Kbd>j</Kbd><Kbd>k</Kbd></KbdGroup> step
        one instruction, page keys a page, and <KbdGroup><Kbd>ctrl</Kbd><Kbd>d</Kbd></KbdGroup>{" "}
        <KbdGroup><Kbd>ctrl</Kbd><Kbd>u</Kbd></KbdGroup> half a screen.
      </>
    ),
  },
  {
    title: "See what each instruction became.",
    body: <>Decompile marks the lines the cursor’s instruction became and scrolls them into view.</>,
  },
  {
    title: "Press a line to find its instruction.",
    body: <>Pressing a line in Decompile moves the cursor to the instruction it came from.</>,
  },
  {
    title: "Follow a call.",
    body: <><Kbd>enter</Kbd> on a call takes the cursor to the function it calls.</>,
  },
  {
    title: "Go to an address or a name.",
    body: (
      <>
        Press <Kbd>G</Kbd> or click the field at the top. An address between instructions lands on
        the next one.
      </>
    ),
  },
  {
    title: "Walk back and forward.",
    body: (
      <>
        <KbdGroup><Kbd>⌘</Kbd><Kbd>[</Kbd></KbdGroup> and <KbdGroup><Kbd>⌘</Kbd><Kbd>]</Kbd></KbdGroup>{" "}
        walk through jumps: following a call, picking a function, or going somewhere with Go To.
      </>
    ),
  },
]

function Tokens({ tokens }: { tokens: Token[] }) {
  return tokens.map(([text, kind], i) => (
    <span key={i} className={tone[kind]}>
      {text}
    </span>
  ))
}

type PaneProps = {
  cursor: string
  moveTo: (address: string) => void
  step: (by: number) => void
}

function DemoWindow({ cursor, moveTo, step, light }: PaneProps & { light: boolean }) {
  const marked = became[cursor] ?? []
  const onKeyDown = (event: KeyboardEvent) => {
    const by = { ArrowDown: 1, j: 1, ArrowUp: -1, k: -1 }[event.key]
    if (!by) return
    event.preventDefault()
    step(by)
  }

  return (
    <div
      className={cn(
        "@container overflow-clip rounded-[10px] bg-syn-surface font-mono text-[12px] leading-5 text-syn-fg shadow-[0_0_0_1px_oklch(0.93_0.003_17.4/0.09),0_1px_3px_oklch(0_0_0/0.05),0_6px_16px_-6px_oklch(0_0_0/0.12),0_30px_60px_-30px_oklch(0_0_0/0.6)]",
        light && "syntax-light"
      )}
    >
      <div className="flex h-9 items-center gap-3 border-b border-syn-border bg-syn-bar px-3 text-syn-fg-3">
        <span className="flex gap-[7px]" aria-hidden>
          <span className="size-[11px] rounded-full bg-[oklch(0.69_0.2_25)]" />
          <span className="size-[11px] rounded-full bg-[oklch(0.83_0.16_80)]" />
          <span className="size-[11px] rounded-full bg-[oklch(0.75_0.2_145)]" />
        </span>
        <SidebarSimpleIcon aria-hidden className="ml-1 size-4" />
        <CaretLeftIcon aria-hidden className="size-3.5" />
        <CaretRightIcon aria-hidden className="size-3.5 opacity-50" />
        <span className="mx-auto flex h-6 w-full max-w-[17rem] items-center gap-2 rounded-md bg-syn-hairline px-2 font-sans text-[11.5px] max-sm:hidden">
          <MagnifyingGlassIcon aria-hidden className="size-3.5" />
          Go to address or symbol
          <span className="ml-auto rounded-[4px] bg-syn-hairline px-1.5 font-mono text-[10px] leading-4">G</span>
        </span>
      </div>

      <div className="grid @min-[40rem]:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <section className="min-w-0 @min-[40rem]:border-r @min-[40rem]:border-syn-border" aria-label="Listing">
          <header className="flex h-7 items-center gap-1.5 px-3 font-sans text-[12px] text-syn-fg">
            <CpuIcon weight="duotone" aria-hidden className="size-3.5 text-syn-mnemonic" />
            Listing
          </header>
          <div
            role="listbox"
            tabIndex={0}
            aria-label="Instructions"
            aria-activedescendant={`insn-${cursor}`}
            onKeyDown={onKeyDown}
            className="pb-2 outline-none focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
          >
            {listing.map((row, i) => {
              if (row.kind === "gap") return <div key={i} aria-hidden className="my-2.5 h-px bg-syn-hairline" />
              if (row.kind === "label")
                return (
                  <div key={i} aria-hidden className="grid grid-cols-[8ch_1fr] gap-x-[1.5ch] px-3 font-semibold text-syn-symbol @min-[44rem]:grid-cols-[8ch_11ch_1fr]">
                    <span />
                    <span className="truncate @min-[44rem]:col-start-3">{row.name}</span>
                  </div>
                )
              const current = row.address === cursor
              return (
                <div
                  key={i}
                  id={`insn-${row.address}`}
                  role="option"
                  aria-selected={current}
                  onClick={() => moveTo(row.address)}
                  className={cn(
                    "grid cursor-default grid-cols-[8ch_5ch_minmax(0,1fr)] gap-x-[1.5ch] px-3 whitespace-pre @min-[44rem]:grid-cols-[8ch_11ch_5ch_minmax(0,1fr)]",
                    current ? "bg-syn-cursor" : "hover:bg-syn-fg/4"
                  )}
                >
                  <span className="text-syn-fg-3">{row.address}</span>
                  <span className="hidden text-syn-fg-4 @min-[44rem]:block">{row.bytes}</span>
                  <span className="text-syn-mnemonic">{row.mnemonic}</span>
                  <span className="truncate"><Tokens tokens={row.operands} /></span>
                </div>
              )
            })}
          </div>
        </section>

        <section className="min-w-0 border-syn-border @max-[40rem]:border-t" aria-label="Decompile">
          <header className="flex h-7 items-center gap-1.5 px-3 font-sans text-[12px] text-syn-fg">
            <BracketsCurlyIcon weight="duotone" aria-hidden className="size-3.5 text-syn-string" />
            Decompile
            <span className="text-syn-fg-3">main</span>
          </header>
          <div className="overflow-hidden pb-3 [mask-image:linear-gradient(90deg,black_85%,transparent)]">
            {decompile.map((line, i) => {
              const source = firstInstruction(i)
              const lineClass = cn(
                "block w-full px-3 text-left whitespace-pre",
                marked.includes(i) && "bg-syn-cursor"
              )
              return source ? (
                <button
                  key={i}
                  type="button"
                  onClick={() => moveTo(source)}
                  aria-label={`Move the cursor to ${source}`}
                  className={cn(lineClass, "cursor-pointer outline-none focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring", !marked.includes(i) && "hover:bg-syn-fg/4")}
                >
                  <Tokens tokens={line} />
                </button>
              ) : (
                <div key={i} className={lineClass}>
                  <Tokens tokens={line} />
                  {line.length === 0 && " "}
                </div>
              )
            })}
          </div>
        </section>
      </div>

      <div className="flex h-6 items-center gap-4 border-t border-syn-border bg-syn-bar px-3 text-[11px] text-syn-fg-3">
        {status.map((field) => (
          <span key={field}>{field}</span>
        ))}
      </div>
    </div>
  )
}

export function ListingDecompile() {
  const [cursor, setCursor] = useState("00423890")
  const [touring, setTouring] = useState(true)
  const root = useRef<HTMLDivElement>(null)

  // Step through main on its own while the demo is on screen, until someone takes over.
  // With reduced motion it waits for them.
  useEffect(() => {
    if (!touring || matchMedia("(prefers-reduced-motion: reduce)").matches) return
    let timer: number | undefined
    const observer = new IntersectionObserver(([entry]) => {
      clearInterval(timer)
      if (!entry.isIntersecting) return
      timer = window.setInterval(() => {
        setCursor((at) => tour[(tour.indexOf(at) + 1) % tour.length])
      }, 1300)
    }, { threshold: 0.4 })
    if (root.current) observer.observe(root.current)
    return () => {
      clearInterval(timer)
      observer.disconnect()
    }
  }, [touring])

  const moveTo = (address: string) => {
    setTouring(false)
    setCursor(address)
  }
  const step = (by: number) => {
    setTouring(false)
    setCursor((at) => instructions[Math.min(Math.max(instructions.indexOf(at) + by, 0), instructions.length - 1)])
  }

  return (
    <div className="grid overflow-clip rounded-tile bg-tile lg:min-h-(--card-h) lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
      <div className="flex flex-col justify-center px-(--inset) py-16 max-lg:pt-12 max-lg:pb-8">
        <h2 className="text-title max-w-[16em]">Listing and Decompile, kept in step</h2>
        <Accordion defaultValue={[0]} className="mt-8 max-w-[28rem]">
          {actions.map((action, i) => (
            <AccordionItem key={i} value={i}>
              <AccordionTrigger>{action.title}</AccordionTrigger>
              <AccordionContent className="text-caption text-ink-muted [&_kbd]:align-[0.1em]">
                <p>{action.body}</p>
              </AccordionContent>
            </AccordionItem>
          ))}
        </Accordion>
        <p className="mt-8 max-w-[26em] text-item text-ink-muted">
          Press <Kbd>⌘K</Kbd> for every command on the current screen, with its shortcut. Type to
          narrow the list.
        </p>
        <div className="mt-8 flex flex-wrap gap-2">
          <a href={readme} className={cn(buttonVariants({ variant: "secondary", size: "lg" }), "pr-[0.9em]")}>
            README
            <ArrowRightIcon aria-hidden className="size-[0.9em]" />
          </a>
        </div>
      </div>

      <div
        ref={root}
        className="paper relative grid place-items-center p-[clamp(0.75rem,4vw,3.5rem)]"
      >
        <Tabs defaultValue="dark" className="w-full max-w-[46rem] gap-4">
          <TabsList aria-label="Theme" className="self-end">
            <TabsTrigger value="dark">
              <MoonIcon weight="duotone" aria-hidden />
              Dark
            </TabsTrigger>
            <TabsTrigger value="light">
              <SunIcon weight="duotone" aria-hidden />
              Light
            </TabsTrigger>
          </TabsList>
          {(["dark", "light"] as const).map((theme) => (
            <TabsContent key={theme} value={theme}>
              <DemoWindow cursor={cursor} moveTo={moveTo} step={step} light={theme === "light"} />
            </TabsContent>
          ))}
        </Tabs>
      </div>
    </div>
  )
}
