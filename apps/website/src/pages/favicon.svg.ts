import logo from "@reve/brand/reve.svg?raw"

// At a fixed address, because search engines want a favicon that does not move.
export const GET = () => new Response(logo, { headers: { "Content-Type": "image/svg+xml" } })
