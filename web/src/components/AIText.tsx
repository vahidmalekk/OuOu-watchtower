import { Fragment, type ReactNode } from 'react'
import { cx } from './ui'

// What an AI model wrote is shown as plain text with a little Markdown. Only bold, code, lists and
// code blocks become elements; everything else stays text. Nothing in it can become a link, an
// image or markup, so text planted on a scanned website cannot make the page load anything.
function inline(text: string): ReactNode[] {
  return text.split(/(\*\*[^*\n]+\*\*|`[^`\n]+`)/g).map((part, i) => {
    if (part.length > 4 && part.startsWith('**') && part.endsWith('**')) return <strong key={i} className="font-semibold">{part.slice(2, -2)}</strong>
    if (part.length > 2 && part.startsWith('`') && part.endsWith('`')) return <code key={i} className="rounded bg-bg px-1 py-0.5 font-mono text-[0.8125em] break-all">{part.slice(1, -1)}</code>
    return <Fragment key={i}>{part}</Fragment>
  })
}

/** A line such as "Why: ..." or "How to fix:" starts with a label; the label is set in bold. */
function labelled(text: string): ReactNode[] {
  const m = /^([A-Z][A-Za-z ]{1,28}):(\s|$)/.exec(text)
  if (!m) return inline(text)
  return [<strong key="label" className="font-semibold">{m[1]}:</strong>, ...inline(text.slice(m[1]!.length + 1))]
}

export function AIText({ text, className }: { text: string; className?: string }) {
  const blocks: ReactNode[] = []
  const lines = text.replace(/\r\n?/g, '\n').split('\n')
  const bullet = /^\s*(?:[-*•]|\d+[.)])\s+/
  const fence = (s: string) => s.trimStart().startsWith('```')
  let i = 0
  while (i < lines.length) {
    const line = lines[i]!
    if (fence(line)) {
      const code: string[] = []
      for (i++; i < lines.length && !fence(lines[i]!); i++) code.push(lines[i]!)
      i++
      blocks.push(<pre key={blocks.length} className="overflow-x-auto rounded-md border border-border bg-bg p-3 font-mono text-[0.8125rem] leading-relaxed">{code.join('\n')}</pre>)
      continue
    }
    if (bullet.test(line)) {
      const ordered = /^\s*\d+[.)]\s+/.test(line)
      const items: string[] = []
      for (; i < lines.length && bullet.test(lines[i]!); i++) items.push(lines[i]!.replace(bullet, ''))
      const cls = cx('flex flex-col gap-1 pl-5', ordered ? 'list-decimal' : 'list-disc')
      const body = items.map((it, k) => <li key={k}>{inline(it)}</li>)
      blocks.push(ordered ? <ol key={blocks.length} className={cls}>{body}</ol> : <ul key={blocks.length} className={cls}>{body}</ul>)
      continue
    }
    if (line.trim() === '') {
      i++
      continue
    }
    const para: string[] = []
    for (; i < lines.length && lines[i]!.trim() !== '' && !bullet.test(lines[i]!) && !fence(lines[i]!); i++) {
      const cleaned = lines[i]!.replace(/^#{1,6}\s+/, '')
      // A new labelled line ("How to fix: ...") starts its own paragraph.
      if (para.length > 0 && /^[A-Z][A-Za-z ]{1,28}:(\s|$)/.test(cleaned)) break
      para.push(cleaned)
    }
    blocks.push(<p key={blocks.length} className="whitespace-pre-wrap">{labelled(para.join('\n'))}</p>)
  }
  return <div className={cx('flex flex-col gap-2.5 break-words', className)}>{blocks}</div>
}
