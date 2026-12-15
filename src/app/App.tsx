import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui/tooltip';
import { AnalysisPage } from '@/pages/AnalysisPage';
import { ApiDocsPage } from '@/pages/ApiDocsPage';
import { AsmDashboardPage } from '@/pages/AsmDashboardPage';
import { ComparePage } from '@/pages/ComparePage';
import { LandingPage } from '@/pages/LandingPage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: false,
    },
  },
});

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<LandingPage />} />
      <Route path="/analyze/:target" element={<AnalysisPage />} />
      <Route path="/asm" element={<AsmDashboardPage />} />
      <Route path="/asm/:target" element={<AsmDashboardPage />} />
      <Route path="/compare" element={<ComparePage />} />
      <Route path="/api" element={<ApiDocsPage />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export function App() {
  const basename =
    import.meta.env.BASE_URL === '/' ? undefined : import.meta.env.BASE_URL.replace(/\/$/, '');
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider delayDuration={200}>
        <BrowserRouter basename={basename}>
          <AppRoutes />
        </BrowserRouter>
      </TooltipProvider>
    </QueryClientProvider>
  );
}
