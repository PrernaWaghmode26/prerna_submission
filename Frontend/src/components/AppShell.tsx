import { Link } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { Shield, LayoutDashboard, AlertTriangle, Upload } from "lucide-react";

const NAV = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard },
  { to: "/alerts", label: "Alerts", icon: AlertTriangle },
  { to: "/upload", label: "Upload Excel", icon: Upload },
] as const;

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-screen bg-background text-foreground">
      <aside className="hidden md:flex w-64 flex-col border-r border-border bg-card/40 backdrop-blur">
        <div className="flex items-center gap-2 px-6 py-5 border-b border-border">
          <Shield className="h-6 w-6 text-primary" />
          <div>
            <div className="text-sm font-semibold tracking-tight">Honeywell Technologies</div>
            <div className="text-xs text-muted-foreground">Anomaly Console</div>
          </div>
        </div>
        <nav className="flex flex-col gap-1 p-3">
          {NAV.map((item) => (
            <Link
              key={item.to}
              to={item.to}
              activeOptions={{ exact: item.to === "/" }}
              className="flex items-center gap-3 rounded-md px-3 py-2 text-sm text-muted-foreground hover:bg-accent hover:text-foreground transition-colors"
              activeProps={{ className: "bg-accent text-foreground" }}
            >
              <item.icon className="h-4 w-4" />
              {item.label}
            </Link>
          ))}
        </nav>

      </aside>
      <main className="flex-1 min-w-0">
        <header className="md:hidden flex items-center gap-2 px-4 py-3 border-b border-border">
          <Shield className="h-5 w-5 text-primary" />
          <span className="font-semibold">Honeywell Technologies</span>
        </header>
        <div className="p-6 md:p-8 max-w-7xl mx-auto">{children}</div>
      </main>
    </div>
  );
}
