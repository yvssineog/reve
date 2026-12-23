import logo from "@reve/brand/reve.svg?raw"

// At a fixed address, because search engines want a favicon that does not move. It gets a size here:
// Firefox stretches an SVG without one when scripts/glitch.ts draws it on a canvas.
const sized = logo.replace("<svg ", '<svg width="1039" height="1039" ')

export const GET = () => new Response(sized, { headers: { "Content-Type": "image/svg+xml" } })
