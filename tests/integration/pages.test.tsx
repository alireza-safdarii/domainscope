import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { TooltipProvider } from '@/components/ui/tooltip';
import { AnalysisPage } from '@/pages/AnalysisPage';
import { ApiDocsPage } from '@/pages/ApiDocsPage';
import { ComparePage } from '@/pages/ComparePage';
import { LandingPage } from '@/pages/LandingPage';

function renderAt(initialRoute: string) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <MemoryRouter initialEntries={[initialRoute]}>
          <Routes>
            <Route path="/" element={<LandingPage />} />
            <Route path="/analyze/:target" element={<AnalysisPage />} />
            <Route path="/compare" element={<ComparePage />} />
            <Route path="/api" element={<ApiDocsPage />} />
          </Routes>
        </MemoryRouter>
      </TooltipProvider>
    </QueryClientProvider>,
  );
}

describe('DomainScope Pages & Routing', () => {
  it('renders Landing Page hero with Domain Health & Domain OSINT buttons and rejects invalid input', async () => {
    const user = userEvent.setup();
    renderAt('/');

    expect(
      screen.getByRole('heading', { name: /Understand Your Domain\. Discover Your Exposure\./i }),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Domain Health' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Domain OSINT' })).toBeInTheDocument();

    const input = screen.getByPlaceholderText('Enter a domain or IP address...');
    await user.type(input, 'http://127.0.0.1:8080');
    await user.click(screen.getByRole('button', { name: 'Analyze' }));

    expect(screen.getByRole('alert')).toBeInTheDocument();
  });

  it('navigates to /analyze/:target when valid domain is submitted', async () => {
    const user = userEvent.setup();
    renderAt('/');

    const input = screen.getByPlaceholderText('Enter a domain or IP address...');
    await user.type(input, 'iana.org');
    await user.click(screen.getByRole('button', { name: 'Analyze' }));

    expect(await screen.findByRole('heading', { name: 'iana.org' })).toBeInTheDocument();
  });

  it('blocks private IP routes directly on /analyze/192.168.1.1', () => {
    renderAt('/analyze/192.168.1.1');
    expect(screen.getByText(/Invalid or Disallowed Target/i)).toBeInTheDocument();
  });

  it('renders Compare and Browser API portal routes', () => {
    renderAt('/compare');
    expect(
      screen.getByRole('heading', { name: /Compare Two Domains or IP Addresses/i }),
    ).toBeInTheDocument();

    renderAt('/api');
    expect(
      screen.getByRole('heading', { name: /DomainScope Client-Side API/i }),
    ).toBeInTheDocument();
  });
});
