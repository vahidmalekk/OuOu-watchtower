export function BrandMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden className={className} fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round">
      <path d="M16 5l6.5 22h-13z" />
      <path d="M12.2 18.5h7.6" />
      <circle cx="16" cy="12.5" r="1.4" fill="currentColor" stroke="none" />
      <path d="M5 9.5c1.6-1 3-1.5 4.5-1.6M27 9.5c-1.6-1-3-1.5-4.5-1.6" opacity=".55" />
    </svg>
  )
}

export function Brand() {
  return (
    <span className="flex items-center gap-2.5">
      <BrandMark className="size-6 text-accent" />
      <span className="font-mono text-[0.8125rem] font-semibold tracking-[0.22em] text-text">WATCHTOWER</span>
    </span>
  )
}
