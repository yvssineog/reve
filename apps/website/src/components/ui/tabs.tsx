import { Tabs as TabsPrimitive } from "@base-ui/react/tabs"
import { cn } from "cn"

// The reference's pill picker: the selected tab filled with ink, the rest a 5% wash.
function Tabs({ className, ...props }: TabsPrimitive.Root.Props) {
  return (
    <TabsPrimitive.Root
      data-slot="tabs"
      className={cn("flex flex-col gap-2", className)}
      {...props}
    />
  )
}

function TabsList({ className, ...props }: TabsPrimitive.List.Props) {
  return (
    <TabsPrimitive.List
      data-slot="tabs-list"
      className={cn("inline-flex w-fit items-center gap-[0.6rem]", className)}
      {...props}
    />
  )
}

function TabsTrigger({ className, ...props }: TabsPrimitive.Tab.Props) {
  return (
    <TabsPrimitive.Tab
      data-slot="tabs-trigger"
      className={cn(
        "relative inline-flex h-[33px] cursor-pointer before:absolute before:inset-x-0 before:-inset-y-1 before:content-[''] items-center justify-center gap-1.5 rounded-full bg-secondary px-[0.8rem] text-caption whitespace-nowrap text-ink-2 outline-none transition-[background-color,color,scale] duration-150 ease-out hover:not-data-active:bg-[oklch(0.93_0.003_17.4/0.09)] active:scale-[0.96] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring data-active:bg-ink data-active:text-page [&_svg]:pointer-events-none [&_svg]:size-4",
        className
      )}
      {...props}
    />
  )
}

function TabsContent({ className, ...props }: TabsPrimitive.Panel.Props) {
  return (
    <TabsPrimitive.Panel
      data-slot="tabs-content"
      className={cn("outline-none", className)}
      {...props}
    />
  )
}

export { Tabs, TabsList, TabsTrigger, TabsContent }
