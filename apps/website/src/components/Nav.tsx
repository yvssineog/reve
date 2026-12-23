import {
  NavigationMenu,
  NavigationMenuItem,
  NavigationMenuLink,
  NavigationMenuList,
} from "@/components/ui/navigation-menu"

const links = [
  { href: "/how-it-works/", label: "How it works" },
  { href: "/#speed", label: "Speed" },
  { href: "/#panes", label: "Panes" },
  { href: "/#features", label: "Features" },
  { href: "/#build", label: "Build" },
]

// Rendered to static HTML: plain links need no script.
export function Nav() {
  return (
    <NavigationMenu className="max-sm:hidden">
      <NavigationMenuList className="gap-7">
        {links.map((link) => (
          <NavigationMenuItem key={link.href}>
            <NavigationMenuLink href={link.href}>{link.label}</NavigationMenuLink>
          </NavigationMenuItem>
        ))}
      </NavigationMenuList>
    </NavigationMenu>
  )
}
