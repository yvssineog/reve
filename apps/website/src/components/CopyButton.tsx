import { useEffect, useState } from "react"
import { CheckIcon, CopyIcon } from "@phosphor-icons/react"
import { Button } from "@/components/ui/button"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"

const swap =
  "absolute transition-[opacity,scale,filter] duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-[opacity]"
const shown = "scale-100 opacity-100 blur-0"
const hidden = "scale-[0.25] opacity-0 blur-[4px]"

// Copies the build commands. Both icons stay mounted and cross-fade.
export function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!copied) return
    const timer = setTimeout(() => setCopied(false), 1600)
    return () => clearTimeout(timer)
  }, [copied])

  return (
    <TooltipProvider delay={300}>
      <Tooltip>
        <TooltipTrigger
          render={
            <Button
              variant="ghost"
              size="icon"
              aria-label={copied ? "Copied" : "Copy the commands"}
              onClick={() => navigator.clipboard.writeText(text).then(() => setCopied(true))}
            />
          }
        >
          <span className="relative grid size-4 place-items-center">
            <CopyIcon aria-hidden className={`${swap} ${copied ? hidden : shown}`} />
            <CheckIcon aria-hidden className={`${swap} text-syn-string ${copied ? shown : hidden}`} />
          </span>
        </TooltipTrigger>
        <TooltipContent>{copied ? "Copied" : "Copy"}</TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}
