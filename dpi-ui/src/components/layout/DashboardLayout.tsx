import { Link, Outlet, useLocation } from "react-router-dom";
import { 
  Shield, 
  Activity, 
  ListTodo, 
  FileText, 
  BarChart3, 
  BellRing, 
  Settings 
} from "lucide-react";
import { cn } from "@/lib/utils";

const navigation = [
  { name: "Dashboard", href: "/", icon: Activity },
  { name: "Traffic", href: "/traffic", icon: Shield },
  { name: "Rules", href: "/rules", icon: ListTodo },
  { name: "Logs", href: "/logs", icon: FileText },
  { name: "Statistics", href: "/statistics", icon: BarChart3 },
  { name: "Alerts", href: "/alerts", icon: BellRing },
  { name: "Settings", href: "/settings", icon: Settings },
];

export function DashboardLayout() {
  const location = useLocation();

  return (
    <div className="flex h-screen bg-background text-foreground">
      {/* Sidebar */}
      <div className="w-64 border-r bg-card flex flex-col">
        <div className="h-16 flex items-center px-6 border-b border-border">
          <Shield className="w-6 h-6 text-primary mr-3" />
          <span className="font-bold text-lg tracking-tight">DPI Firewall</span>
        </div>
        <nav className="flex-1 px-4 py-6 space-y-2 overflow-y-auto">
          {navigation.map((item) => {
            const isActive = location.pathname === item.href;
            return (
              <Link
                key={item.name}
                to={item.href}
                className={cn(
                  "flex items-center px-3 py-2.5 rounded-md text-sm font-medium transition-colors",
                  isActive
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:bg-accent hover:text-accent-foreground"
                )}
              >
                <item.icon className="w-5 h-5 mr-3 flex-shrink-0" />
                {item.name}
              </Link>
            );
          })}
        </nav>
        <div className="p-4 border-t border-border text-xs text-center text-muted-foreground">
          v1.0.0
        </div>
      </div>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <header className="h-16 border-b bg-card flex items-center justify-between px-6 shrink-0">
          <h1 className="text-lg font-medium">
            {navigation.find((n) => n.href === location.pathname)?.name || "Dashboard"}
          </h1>
          <div className="flex items-center space-x-4">
            <span className="flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-2 w-2 rounded-full bg-emerald-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
            </span>
            <span className="text-sm text-muted-foreground">System Active</span>
          </div>
        </header>
        <main className="flex-1 overflow-auto p-6 bg-muted/20">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
