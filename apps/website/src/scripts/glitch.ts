// The mark on the open-source tile breaks up: rows tear sideways, and blocks show bytes in place of
// the picture. Each frame is a hard cut at a low rate, so that it reads as a machine that lags.
// It plays three times, under five seconds, when the tile comes into view, then only under the pointer.
const CELL = 16
const MARGIN = 4 // cells around the mark, for rows that tear past its edge
const FRAME_MS = 85
const TORN_FRAMES = 7
const CALM_FRAMES = 11
const CYCLE = TORN_FRAMES + CALM_FRAMES
const HUES = ["--lavender", "--lavender", "--indigo", "--syn-mnemonic", "--syn-external"]

const whole = (low: number, high: number) => low + Math.floor(Math.random() * (high - low + 1))

export function glitch(mark: HTMLElement, bytes: string[]) {
  const image = mark.querySelector("img")!
  const canvas = mark.querySelector("canvas")!
  const context = canvas.getContext("2d")!
  const still = matchMedia("(prefers-reduced-motion: reduce)")
  const styles = getComputedStyle(mark)
  const tile = styles.getPropertyValue("--tile")
  const hues = HUES.map((name) => styles.getPropertyValue(name))

  const picture = document.createElement("canvas")
  let size = 0
  let cells = 0
  let filled: boolean[] = []
  let left = 0
  let timer: number | undefined
  let pointer: { row: number; col: number } | undefined

  // Draws the picture once per size and notes which cells it fills.
  function measure() {
    if (size === mark.clientWidth) return
    size = mark.clientWidth
    const scale = Math.min(devicePixelRatio, 2)
    const extent = size + 2 * MARGIN * CELL
    canvas.width = canvas.height = extent * scale
    canvas.style.width = canvas.style.height = `${extent}px`
    canvas.style.left = canvas.style.top = `${-MARGIN * CELL}px`
    context.setTransform(scale, 0, 0, scale, MARGIN * CELL * scale, MARGIN * CELL * scale)
    context.font = `500 10px "JetBrains Mono Variable", monospace`
    context.textAlign = "center"
    context.textBaseline = "middle"
    picture.width = picture.height = size * scale
    picture.getContext("2d")!.drawImage(image, 0, 0, picture.width, picture.height)

    cells = Math.ceil(size / CELL)
    const small = document.createElement("canvas")
    small.width = small.height = cells
    const sampler = small.getContext("2d", { willReadFrequently: true })!
    sampler.drawImage(image, 0, 0, size / CELL, size / CELL)
    const { data } = sampler.getImageData(0, 0, cells, cells)
    filled = Array.from({ length: cells * cells }, (_, i) => data[i * 4 + 3] > 110)
  }

  function showByte(row: number, col: number) {
    if (row < 0 || col < 0 || row >= cells || col >= cells) return
    const at = row * cells + col
    context.fillStyle = tile
    context.fillRect(col * CELL, row * CELL, CELL, CELL)
    if (!filled[at]) return
    context.fillStyle = hues[(at * 7 + row) % hues.length]
    context.fillText(bytes[at % bytes.length], (col + 0.5) * CELL, (row + 0.5) * CELL)
  }

  function tear() {
    const y = whole(0, cells - 3) * CELL
    const height = whole(1, 3) * CELL
    const shift = whole(1, 3) * (Math.random() < 0.5 ? -CELL : CELL)
    const scale = picture.width / size
    context.clearRect(0, y, size, height)
    context.drawImage(picture, 0, y * scale, picture.width, height * scale, shift, y, size, height)
  }

  function expose() {
    const row = whole(0, cells - 4)
    const col = whole(0, cells - 6)
    const rows = whole(2, 4)
    const cols = whole(3, 7)
    for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) showByte(row + r, col + c)
  }

  function frame() {
    if (pointer && left === 0) left = CYCLE
    const torn = left > 0 && (left - 1) % CYCLE >= CALM_FRAMES
    left = Math.max(left - 1, 0)

    mark.toggleAttribute("data-glitch", torn || pointer !== undefined)
    context.clearRect(-MARGIN * CELL, -MARGIN * CELL, size + 2 * MARGIN * CELL, size + 2 * MARGIN * CELL)
    context.drawImage(picture, 0, 0, size, size)
    if (torn) {
      for (let i = whole(1, 3); i > 0; i--) tear()
      for (let i = whole(1, 2); i > 0; i--) expose()
    }
    if (pointer)
      for (let r = -2; r <= 2; r++)
        for (let c = -2; c <= 2; c++)
          if (Math.hypot(r, c) + Math.random() < 2.8) showByte(pointer.row + r, pointer.col + c)

    timer = left > 0 || pointer ? window.setTimeout(frame, FRAME_MS) : undefined
  }

  function play() {
    if (still.matches || timer !== undefined) return
    measure()
    frame()
  }

  new IntersectionObserver(
    ([entry]) => {
      left = entry.isIntersecting ? 3 * CYCLE : 0
      if (entry.isIntersecting) image.decode().then(play)
      else pointer = undefined
    },
    { threshold: 0.6 }
  ).observe(mark)

  mark.addEventListener("pointermove", (event) => {
    const box = mark.getBoundingClientRect()
    pointer = {
      row: Math.floor((event.clientY - box.top) / CELL),
      col: Math.floor((event.clientX - box.left) / CELL),
    }
    play()
  })
  mark.addEventListener("pointerleave", () => {
    pointer = undefined
  })
}
