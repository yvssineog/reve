import { cn } from "cn"

// The app's key badge, as on the Go To field: a small raised key in the mono face.
function Kbd({ className, ...props }: React.ComponentProps<"kbd">) {
  return (
    <kbd
      data-slot="kbd"
      className={cn(
        "pointer-events-none inline-flex h-[1.55em] w-fit min-w-[1.55em] items-center justify-center rounded-[0.35em] bg-[oklch(0.93_0.003_17.4/0.08)] px-[0.38em] font-mono text-[0.78em] leading-none font-medium text-ink shadow-[inset_0_0_0_0.5px_var(--rule),inset_0_-1px_0_oklch(0_0_0/0.35)] select-none [&_svg:not([class*='size-'])]:size-[0.95em]",
        className
      )}
      {...props}
    />
  )
}

function KbdGroup({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <kbd
      data-slot="kbd-group"
      className={cn("inline-flex items-center gap-[0.3em]", className)}
      {...props}
    />
  )
}

export { Kbd, KbdGroup }
