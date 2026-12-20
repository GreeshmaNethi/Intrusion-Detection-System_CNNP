import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

import { ThemeProvider, useTheme } from '../context/ThemeContext';
import { AuthProvider } from '../context/AuthContext';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  StatCard,
  StatusBadge,
} from '../components/UIPrimitives';
import LoginPage from '../pages/LoginPage';
import PacketTracerPage from '../pages/PacketTracerPage';

function ThemeProbe() {
  const { theme, toggleTheme } = useTheme();
  return (
    <div>
      <span data-testid="theme-val">{theme}</span>
      <button onClick={toggleTheme}>Switch Theme</button>
    </div>
  );
}

describe('NetSentinel AI Frontend Interactions', () => {
  it('defaults to Warm Ivory light theme and toggles cleanly to dark', () => {
    localStorage.removeItem('netsentinel_theme');
    render(
      <ThemeProvider>
        <ThemeProbe />
      </ThemeProvider>
    );
    expect(screen.getByTestId('theme-val')).toHaveTextContent('light');
    fireEvent.click(screen.getByText('Switch Theme'));
    expect(screen.getByTestId('theme-val')).toHaveTextContent('dark');
  });

  it('renders UIPrimitives loading, empty, error retry, stat card and status badges', () => {
    const onRetry = vi.fn();
    render(
      <div>
        <StatCard title="Malicious Traffic" value="42" subtitle="Demo check" />
        <StatusBadge value="critical" />
        <StatusBadge value="false_positive" />
        <LoadingState label="Fetching flows..." />
        <EmptyState title="No items" message="Nothing here yet" />
        <ErrorState message="Server unreachable" onRetry={onRetry} />
      </div>
    );
    expect(screen.getByText('Malicious Traffic')).toBeInTheDocument();
    expect(screen.getByText('42')).toBeInTheDocument();
    expect(screen.getByText('critical')).toBeInTheDocument();
    expect(screen.getByText('false positive')).toBeInTheDocument();
    expect(screen.getByText('Fetching flows...')).toBeInTheDocument();
    expect(screen.getByText('No items')).toBeInTheDocument();
    fireEvent.click(screen.getByText('Try Again'));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it('validates login/registration form inputs and switches tabs on LoginPage', () => {
    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter>
            <LoginPage />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );

    expect(screen.getByText('Welcome back, Analyst')).toBeInTheDocument();
    fireEvent.click(screen.getByText('Create Account'));
    expect(screen.getByText('Register your Analyst Account')).toBeInTheDocument();

    const nameInput = screen.getByPlaceholderText('e.g. Rohan Sharma');
    const emailInput = screen.getByPlaceholderText('analyst@netsentinel.ai');
    const pwdInput = screen.getByPlaceholderText('••••••••');

    fireEvent.change(nameInput, { target: { value: 'Rohan Sharma' } });
    fireEvent.change(emailInput, { target: { value: 'rohan@lab.edu' } });
    fireEvent.change(pwdInput, { target: { value: '123' } });
    fireEvent.submit(pwdInput.closest('form'));

    expect(screen.getByText('Password must be at least 6 characters.')).toBeInTheDocument();
  });

  it('renders Cisco Packet Tracer guide with separate-module notice and copyable IOS blocks', async () => {
    render(
      <MemoryRouter>
        <PacketTracerPage />
      </MemoryRouter>
    );
    expect(screen.getByText('Cisco Packet Tracer Integration Guide')).toBeInTheDocument();
    expect(screen.getByText(/Separate Simulation & ML Modules/i)).toBeInTheDocument();
    const copyButtons = screen.getAllByText('Copy IOS');
    expect(copyButtons.length).toBeGreaterThanOrEqual(3);
    fireEvent.click(copyButtons[0]);
    expect(await screen.findByText('Copied!')).toBeInTheDocument();
  });
});
