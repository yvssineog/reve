import { Accordion as AccordionPrimitive } from "@base-ui/react/accordion"
import { cn } from "cn"
import { CaretDownIcon } from "@phosphor-icons/react"

// The reference's list of primitives: a caret that turns, a muted label that brightens
// when hovered or open, and a panel whose height eases on the drawer curve.
function Accordion({ className, ...props }: AccordionPrimitive.Root.Props) {
  return (
    <AccordionPrimitive.Root
      data-slot="accordion"
      className={cn("flex w-full flex-col", className)}
      {...props}
    />
  )
}

function AccordionItem({ className, ...props }: AccordionPrimitive.Item.Props) {
  return (
    <AccordionPrimitive.Item
      data-slot="accordion-item"
      className={cn(className)}
      {...props}
    />
  )
}

function AccordionTrigger({
  className,
  children,
  ...props
}: AccordionPrimitive.Trigger.Props) {
  return (
    <AccordionPrimitive.Header className="flex">
      <AccordionPrimitive.Trigger
        data-slot="accordion-trigger"
        className={cn(
          "group/accordion-trigger grid w-full cursor-pointer grid-cols-[1rem_1fr] items-baseline gap-[0.6rem] rounded-md py-[0.6rem] text-left text-item text-ink-2 outline-none transition-colors duration-150 hover:text-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring aria-expanded:text-ink",
          className
        )}
        {...props}
      >
        <CaretDownIcon
          data-slot="accordion-trigger-icon"
          weight="bold"
          aria-hidden
          className="size-4 -rotate-90 self-center text-ink-faint transition-[rotate] duration-[250ms] ease-drawer group-aria-expanded/accordion-trigger:rotate-0 motion-reduce:transition-none"
        />
        <span>{children}</span>
      </AccordionPrimitive.Trigger>
    </AccordionPrimitive.Header>
  )
}

function AccordionContent({
  className,
  children,
  ...props
}: AccordionPrimitive.Panel.Props) {
  return (
    <AccordionPrimitive.Panel
      data-slot="accordion-content"
      className="h-(--accordion-panel-height) overflow-hidden transition-[height] duration-[250ms] ease-drawer data-ending-style:h-0 data-starting-style:h-0 motion-reduce:transition-none"
      {...props}
    >
      <div className={cn("pb-3 pl-[1.6rem]", className)}>{children}</div>
    </AccordionPrimitive.Panel>
  )
}

export { Accordion, AccordionItem, AccordionTrigger, AccordionContent }
