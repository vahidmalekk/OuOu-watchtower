import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
import './styles/index.css'

import { QueryCache, QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query'
import { createRootRouteWithContext, createRoute, createRouter, Link, Outlet, redirect, RouterProvider } from '@tanstack/react-router'
import { StrictMode, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { AppShell } from './app/AppShell'
import { Alert, ErrorState, PageHeader, Spinner, ToastProvider } from './components/ui'
import { ApiError } from './lib/api'
import { sessionQuery, setupStatusQuery } from './lib/session'
import { applyTheme } from './lib/theme'
import { CredentialsPage, NotificationsPage, ToolsPage, WorkersPage } from './routes/Admin'
import { AIProvidersPage } from './routes/AI'
import { AssistantPage } from './routes/Assistant'
import { AuditLogsPage } from './routes/AuditLogs'
import { AlertsPage, AssetsPage, EventsPage, ScanDetailPage, ScansPage, VulnerabilitiesPage } from './routes/Discovery'
import { NucleiPage } from './routes/Vulns'
import { ScreenshotsPage } from './routes/Screenshots'
import { ProjectDetailPage, ProjectFormPage, ProjectsPage } from './routes/Projects'
import { LoginPage, SetupPage } from './routes/Auth'
import { LandingPage } from './routes/Landing'
import { OverviewPage } from './routes/Overview'
import { AccountSettings, SettingsLayout, TokenSettings, UserSettings } from './routes/Settings'

applyTheme()

const queryClient = new QueryClient({
  queryCache: new QueryCache({
    onError: (error, query) => {
      // A 401 on any data query means the session ended: go back to sign-in.
      if (error instanceof ApiError && error.status === 401 && query.queryKey[0] !== 'session') {
        queryClient.setQueryData(sessionQuery.queryKey, null)
        if (!['/login', '/setup', '/welcome'].includes(window.location.pathname)) window.location.assign('/login')
      }
    },
  }),
  defaultOptions: {
    queries: {
      retry: (count, error) => !(error instanceof ApiError && error.status >= 400 && error.status < 500) && count < 2,
      refetchOnWindowFocus: false,
    },
  },
})

function NotFound() {
  return (
    <main className="grid min-h-[60dvh] place-items-center px-4">
      <div>
        <PageHeader title="Page not found" description="There is nothing at this address." />
        <Link to="/" className="font-medium text-link underline underline-offset-2">
          Go to the overview
        </Link>
      </div>
    </main>
  )
}

const rootRoute = createRootRouteWithContext<{ queryClient: QueryClient }>()({
  component: Outlet,
  notFoundComponent: NotFound,
  errorComponent: ({ error, reset }) => (
    <main className="mx-auto max-w-xl p-6">
      <ErrorState error={error} onRetry={reset} />
    </main>
  ),
  pendingComponent: () => (
    <main className="grid min-h-dvh place-items-center">
      <Spinner label="Loading Watchtower" />
    </main>
  ),
})

const loginRoute = createRoute({ getParentRoute: () => rootRoute, path: '/login', component: LoginPage })
const setupRoute = createRoute({ getParentRoute: () => rootRoute, path: '/setup', component: SetupPage })
// The public landing page: what a visitor who is not signed in sees at the root address.
const welcomeRoute = createRoute({ getParentRoute: () => rootRoute, path: '/welcome', component: LandingPage })

const appRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: 'app',
  component: AppShell,
  beforeLoad: async ({ context, location }) => {
    const session = await context.queryClient.fetchQuery(sessionQuery)
    if (!session) {
      const status = await context.queryClient.fetchQuery(setupStatusQuery)
      if (status.setup_required) throw redirect({ to: '/setup' })
      // The root address shows the landing page; any deeper address goes straight to sign-in.
      throw redirect({ to: location.pathname === '/' ? '/welcome' : '/login' })
    }
  },
})

const rank = { viewer: 1, operator: 2, admin: 3 } as const
const roleText = { viewer: 'viewer', operator: 'operator or administrator', admin: 'administrator' } as const

/** Shown instead of a page the signed-in role may not use. Says what is missing and who can help. */
function Forbidden({ need }: { need: keyof typeof rank }) {
  const { data } = useQuery(sessionQuery)
  return (
    <>
      <PageHeader title="You do not have permission for this page" />
      <div className="max-w-2xl">
        <Alert tone="warning" title={`This page needs the ${roleText[need]} role`}>
          <p>
            You are signed in as <span className="font-mono text-text">{data?.user.email}</span> with the <strong className="font-semibold text-text">{data?.user.role}</strong> role
            {data?.user.role === 'viewer' ? ', which is read-only' : ''}. An administrator can change your role under Settings → Users, or you can sign in with another account.
          </p>
          <p className="mt-2">
            <Link to="/" className="font-medium text-link underline underline-offset-2">
              Back to the overview
            </Link>
          </p>
        </Alert>
      </div>
    </>
  )
}

/** Wraps a page so that an insufficient role sees an explanation rather than a silent redirect. */
function guard(need: keyof typeof rank, Page: () => ReactNode) {
  return function Guarded() {
    const { data } = useQuery(sessionQuery)
    const role = data?.user.role ?? 'viewer'
    return rank[role] >= rank[need] ? <Page /> : <Forbidden need={need} />
  }
}

const overviewRoute = createRoute({ getParentRoute: () => appRoute, path: '/', component: OverviewPage })
const projectsRoute = createRoute({ getParentRoute: () => appRoute, path: '/projects', component: ProjectsPage })
const projectNewRoute = createRoute({ getParentRoute: () => appRoute, path: '/projects/new', component: guard('operator', ProjectFormPage) })
const projectRoute = createRoute({ getParentRoute: () => appRoute, path: '/projects/$id', component: ProjectDetailPage })
const projectEditRoute = createRoute({ getParentRoute: () => appRoute, path: '/projects/$id/edit', component: guard('operator', ProjectFormPage) })
const assetsRoute = createRoute({ getParentRoute: () => appRoute, path: '/assets', component: AssetsPage })
const vulnsRoute = createRoute({ getParentRoute: () => appRoute, path: '/vulnerabilities', component: VulnerabilitiesPage })
const screenshotsRoute = createRoute({ getParentRoute: () => appRoute, path: '/screenshots', component: ScreenshotsPage })
const scansRoute = createRoute({ getParentRoute: () => appRoute, path: '/scans', component: ScansPage })
const scanRoute = createRoute({ getParentRoute: () => appRoute, path: '/scans/$id', component: ScanDetailPage })
const eventsRoute = createRoute({ getParentRoute: () => appRoute, path: '/events', component: EventsPage })
const alertsRoute = createRoute({ getParentRoute: () => appRoute, path: '/alerts', component: AlertsPage })
const toolsRoute = createRoute({ getParentRoute: () => appRoute, path: '/tools', component: ToolsPage })
const nucleiRoute = createRoute({ getParentRoute: () => appRoute, path: '/tools/nuclei', component: NucleiPage })
const credentialsRoute = createRoute({ getParentRoute: () => appRoute, path: '/credentials', component: guard('admin', CredentialsPage) })
const assistantRoute = createRoute({ getParentRoute: () => appRoute, path: '/assistant', component: guard('operator', AssistantPage) })
const assistantConversationRoute = createRoute({ getParentRoute: () => appRoute, path: '/assistant/$id', component: guard('operator', AssistantPage) })
const aiRoute = createRoute({ getParentRoute: () => appRoute, path: '/ai-providers', component: guard('admin', AIProvidersPage) })
const notificationsRoute = createRoute({ getParentRoute: () => appRoute, path: '/notifications', component: guard('operator', NotificationsPage) })
const workersRoute = createRoute({ getParentRoute: () => appRoute, path: '/workers', component: WorkersPage })
const auditRoute = createRoute({ getParentRoute: () => appRoute, path: '/audit-logs', component: guard('admin', AuditLogsPage) })
const settingsRoute = createRoute({ getParentRoute: () => appRoute, path: '/settings', component: SettingsLayout })
const settingsIndexRoute = createRoute({ getParentRoute: () => settingsRoute, path: '/', beforeLoad: () => { throw redirect({ to: '/settings/account' }) } })
const accountRoute = createRoute({ getParentRoute: () => settingsRoute, path: '/account', component: AccountSettings })
const tokensRoute = createRoute({ getParentRoute: () => settingsRoute, path: '/tokens', component: TokenSettings })
const usersRoute = createRoute({ getParentRoute: () => settingsRoute, path: '/users', component: guard('admin', UserSettings) })

const routeTree = rootRoute.addChildren([
  loginRoute,
  setupRoute,
  welcomeRoute,
  appRoute.addChildren([overviewRoute, projectsRoute, projectNewRoute, projectRoute, projectEditRoute, assetsRoute, vulnsRoute, screenshotsRoute, scansRoute, scanRoute, alertsRoute, eventsRoute, toolsRoute, nucleiRoute, credentialsRoute, aiRoute, assistantRoute, assistantConversationRoute, notificationsRoute, workersRoute, auditRoute, settingsRoute.addChildren([settingsIndexRoute, accountRoute, tokensRoute, usersRoute])]),
])

const router = createRouter({ routeTree, context: { queryClient }, defaultPendingMs: 300, defaultPreload: false })

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <RouterProvider router={router} />
      </ToastProvider>
    </QueryClientProvider>
  </StrictMode>,
)
