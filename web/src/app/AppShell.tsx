import { useQuery } from '@tanstack/react-query'
import { Link, Outlet, useRouterState } from '@tanstack/react-router'
import { Activity, Bell, BellRing, Boxes, Camera, Cpu, FolderKanban, History, KeyRound, LogOut, Menu, MessagesSquare, Moon, Radar, ScrollText, Settings, Sparkles, Sun, Wrench, X, type LucideIcon, ShieldAlert } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Brand } from '../components/Brand'
import { Button, Tag, cx } from '../components/ui'
import { sessionQuery, useSignOut } from '../lib/session'
import { useTheme } from '../lib/theme'

type Role = 'viewer' | 'operator' | 'admin'
type NavItem = { to: string; label: string; icon: LucideIcon; match: string; min?: Role }

const rank: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 }

const groups: { title: string; items: NavItem[] }[] = [
  {
    title: 'Monitor',
    items: [
      { to: '/', label: 'Overview', icon: Activity, match: '/' },
      { to: '/projects', label: 'Projects', icon: FolderKanban, match: '/projects' },
      { to: '/assets', label: 'Assets', icon: Boxes, match: '/assets' },
      { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert, match: '/vulnerabilities' },
      { to: '/screenshots', label: 'Screenshots', icon: Camera, match: '/screenshots' },
      { to: '/scans', label: 'Scans', icon: Radar, match: '/scans' },
      { to: '/alerts', label: 'Alerts', icon: BellRing, match: '/alerts' },
      { to: '/events', label: 'Events', icon: History, match: '/events' },
      { to: '/assistant', label: 'Assistant', icon: MessagesSquare, match: '/assistant', min: 'operator' },
    ],
  },
  {
    title: 'Configure',
    items: [
      { to: '/tools', label: 'Tools', icon: Wrench, match: '/tools' },
      { to: '/credentials', label: 'API Credentials', icon: KeyRound, match: '/credentials', min: 'admin' },
      { to: '/ai-providers', label: 'AI Providers', icon: Sparkles, match: '/ai-providers', min: 'admin' },
      { to: '/notifications', label: 'Notifications', icon: Bell, match: '/notifications', min: 'operator' },
      { to: '/workers', label: 'Workers', icon: Cpu, match: '/workers' },
    ],
  },
  {
    title: 'Administer',
    items: [
      { to: '/audit-logs', label: 'Audit Logs', icon: ScrollText, match: '/audit-logs', min: 'admin' },
      { to: '/settings/account', label: 'Settings', icon: Settings, match: '/settings' },
    ],
  },
]

function Sidebar({ onNavigate, hideBrand }: { onNavigate?: () => void; hideBrand?: boolean }) {
  const { data: session } = useQuery(sessionQuery)
  const path = useRouterState({ select: (s) => s.location.pathname })
  const [theme, setTheme] = useTheme()
  const signOut = useSignOut()
  const user = session?.user
  return (
    <div className="flex h-full flex-col">
      {!hideBrand && (
        <div className="flex h-14 items-center border-b border-border px-4">
          <Link to="/" onClick={onNavigate} aria-label="Watchtower — Overview" className="rounded">
            <Brand />
          </Link>
        </div>
      )}
      <nav aria-label="Main" className="flex-1 overflow-y-auto px-2 py-3">
        {groups.map((g) => {
          const items = g.items.filter((n) => !n.min || (user && rank[user.role] >= rank[n.min]))
          if (items.length === 0) return null
          return (
            <div key={g.title} className="mb-4">
              <h2 className="mb-1 px-2.5 text-[0.6875rem] font-medium tracking-wider text-subtle uppercase">{g.title}</h2>
              <ul className="flex flex-col gap-0.5">
                {items.map((n) => {
                  const active = n.match === '/' ? path === '/' : path.startsWith(n.match)
                  return (
                    <li key={n.to}>
                      <Link
                        to={n.to}
                        onClick={onNavigate}
                        aria-current={active ? 'page' : undefined}
                        className={cx(
                          'flex min-h-9 items-center gap-2.5 rounded-md border-l-2 px-2.5 text-[0.8125rem] font-medium',
                          active ? 'border-accent bg-raised text-text' : 'border-transparent text-muted hover:bg-raised hover:text-text',
                        )}
                      >
                        <n.icon aria-hidden className={cx('size-4', active && 'text-accent')} />
                        {n.label}
                      </Link>
                    </li>
                  )
                })}
              </ul>
            </div>
          )
        })}
      </nav>
      <div className="border-t border-border p-3">
        {user && (
          <div className="mb-3 min-w-0 px-1">
            <p className="truncate text-[0.8125rem] font-medium text-text">{user.display_name}</p>
            <p className="flex items-center gap-2 truncate text-[0.75rem] text-muted">
              <span className="truncate font-mono">{user.email}</span>
              <Tag>{user.role}</Tag>
            </p>
          </div>
        )}
        <div className="flex gap-2">
          <Button
            size="sm"
            variant="ghost"
            icon={theme === 'dark' ? Sun : Moon}
            aria-pressed={theme === 'light'}
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            className="flex-1 justify-start"
          >
            Light theme
          </Button>
          <Button size="sm" variant="ghost" icon={LogOut} onClick={signOut}>
            Sign out
          </Button>
        </div>
      </div>
    </div>
  )
}

export function AppShell() {
  const [open, setOpen] = useState(false)
  const path = useRouterState({ select: (s) => s.location.pathname })
  useEffect(() => setOpen(false), [path])
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false)
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open])
  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[15rem_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:font-medium focus:text-on-accent">
        Skip to main content
      </a>
      <aside aria-label="Sidebar" className="sticky top-0 hidden h-dvh border-r border-border bg-surface lg:block">
        <Sidebar />
      </aside>
      <div className="min-w-0">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b border-border bg-surface px-4 lg:hidden">
          <Brand />
          <Button size="sm" icon={open ? X : Menu} aria-expanded={open} aria-controls="mobile-nav" onClick={() => setOpen((o) => !o)}>
            Menu
          </Button>
        </header>
        {open && (
          <aside id="mobile-nav" aria-label="Sidebar" className="fixed inset-x-0 top-14 bottom-0 z-20 border-b border-border bg-surface lg:hidden">
            <Sidebar hideBrand onNavigate={() => setOpen(false)} />
          </aside>
        )}
        <main id="main" tabIndex={-1} className="mx-auto w-full max-w-[82rem] px-4 py-6 outline-none sm:px-6 lg:px-8 lg:py-8">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
