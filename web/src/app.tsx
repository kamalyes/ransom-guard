import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router'
import { Toaster } from 'sonner'
import { AppShell } from '@/components/app-shell'
import { ConfirmProvider } from '@/components/confirm'
import { ViewerProvider } from '@/components/remote-viewer'
import { TokenGate } from '@/components/token-gate'
import { AlertsPage } from '@/pages/alerts'
import { AuditPage } from '@/pages/audit'
import { CommandsPage } from '@/pages/commands'
import { DevicesPage } from '@/pages/devices'
import { OverviewPage } from '@/pages/overview'
import { SessionsPage } from '@/pages/sessions'
import { WallPage } from '@/pages/wall'
import { ThemeProvider, useTheme } from '@/lib/theme-provider'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
      staleTime: 1000,
    },
  },
})

function AppToaster() {
  const { mode } = useTheme()
  return <Toaster position="bottom-right" richColors closeButton theme={mode} offset={{ bottom: 120, right: 22 }} />
}

export default function App() {
  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <ConfirmProvider>
          <TokenGate>
            <BrowserRouter>
              <ViewerProvider>
                <AppShell>
                  <Routes>
                    <Route path="/" element={<OverviewPage />} />
                    <Route path="/devices" element={<DevicesPage />} />
                    <Route path="/wall" element={<WallPage />} />
                    <Route path="/sessions" element={<SessionsPage />} />
                    <Route path="/alerts" element={<AlertsPage />} />
                    <Route path="/commands" element={<CommandsPage />} />
                    <Route path="/audit" element={<AuditPage />} />
                    <Route path="*" element={<Navigate to="/" replace />} />
                  </Routes>
                </AppShell>
              </ViewerProvider>
            </BrowserRouter>
          </TokenGate>
          <AppToaster />
        </ConfirmProvider>
      </QueryClientProvider>
    </ThemeProvider>
  )
}
