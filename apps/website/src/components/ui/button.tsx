import { Button as ButtonPrimitive } from "@base-ui/react/button"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "cn"

// Pills, as in the reference: primary is the logo's lavender, secondary a 5% ink wash.
// Hover dims the primary and deepens the wash; press scales to 0.96.
const buttonVariants = cva(
  "group/button relative inline-flex shrink-0 items-center justify-center rounded-full whitespace-nowrap outline-none select-none transition-[opacity,background-color,color,scale] duration-150 ease-out active:scale-[0.96] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:pointer-events-none disabled:opacity-50 [&_svg]:pointer-events-none [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground font-medium hover:opacity-[0.82]",
        secondary:
          "bg-secondary text-secondary-foreground hover:bg-[oklch(0.93_0.003_17.4/0.09)]",
        ghost: "text-ink-muted hover:bg-secondary hover:text-ink",
        link: "text-ink underline decoration-ink/35 underline-offset-[0.18em] hover:decoration-ink",
      },
      size: {
        default: "h-[30px] gap-1.5 px-4 text-caption before:absolute before:inset-x-0 before:-inset-y-[5px] before:content-['']",
        lg: "h-10 gap-[0.35em] px-[1.05em] text-item",
        xl: "h-[1.6em] gap-[0.4em] px-[0.8em] text-[clamp(1.1875rem,1.05rem+0.3vw,1.375rem)] tracking-[-0.027em] before:absolute before:inset-x-0 before:-inset-y-[5px] before:content-['']",
        icon: "size-8 before:absolute before:-inset-1 before:content-[''] [&_svg:not([class*='size-'])]:size-4",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
)

function Button({
  className,
  variant = "default",
  size = "default",
  ...props
}: ButtonPrimitive.Props & VariantProps<typeof buttonVariants>) {
  return (
    <ButtonPrimitive
      data-slot="button"
      className={cn(buttonVariants({ variant, size, className }))}
      {...props}
    />
  )
}

export { Button, buttonVariants }
