import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  FolderOpen,
  FolderSync,
  Globe,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  Radio,
  ScrollText,
  Send,
  Server,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
  Terminal,
  Users,
  Wrench,
} from "lucide-react";

import { t } from "@/i18n";
import type { UserRole } from "@/lib/types";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
  adminOnly?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
  adminOnly?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: t("Overview"),
    items: [
      { id: "dashboard", title: t("Dashboard"), url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: t("Chat"), url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 2,
    label: t("Engagements"),
    items: [
      { id: "tasks", title: t("Tasks"), url: "/function/tasks", icon: Target },
      { id: "findings", title: t("Findings"), url: "/function/findings", icon: Bug },
      { id: "assets", title: t("Assets"), url: "/function/assets", icon: Network },
      { id: "sync", title: t("Asset Sync"), url: "/function/sync", icon: FolderSync, adminOnly: true },
      { id: "workspace", title: t("Workspace"), url: "/function/workspace", icon: FolderOpen, adminOnly: true },
    ],
  },
  {
    id: 3,
    label: t("Evidence"),
    items: [
      { id: "traffic", title: t("Traffic"), url: "/function/traffic", icon: Activity, adminOnly: true },
      { id: "browser", title: t("Browser"), url: "/function/browser", icon: Globe, adminOnly: true },
      { id: "commands", title: t("Tool Execution"), url: "/function/commands", icon: Terminal, adminOnly: true },
      { id: "llm-records", title: t("LLM Recording"), url: "/function/llm-records", icon: Radio, adminOnly: true },
    ],
  },
  {
    id: 4,
    label: t("AI & Tools"),
    items: [
      { id: "llm", title: t("LLM"), url: "/system/llm", icon: Brain },
      { id: "agents", title: t("Agent"), url: "/system/agents", icon: Bot },
      { id: "skills", title: t("Skill"), url: "/system/skills", icon: Sparkles },
      { id: "tools", title: t("Tools"), url: "/system/tools", icon: Wrench },
      { id: "mcp", title: t("MCP"), url: "/system/mcp", icon: Plug },
    ],
  },
  {
    id: 5,
    label: t("Guardrails"),
    items: [
      { id: "intercept", title: t("Interception Rules"), url: "/system/intercept", icon: ShieldAlert },
      {
        id: "asset-intercept",
        title: t("Asset Interception"),
        url: "/system/intercept/assets",
        icon: Ban,
      },
      {
        id: "approvals",
        title: t("Approval Records"),
        url: "/system/intercept/approvals",
        icon: ClipboardList,
        adminOnly: true,
      },
    ],
  },
  {
    id: 6,
    label: t("Administration"),
    items: [
      { id: "users", title: t("Users"), url: "/system/users", icon: Users, adminOnly: true },
      { id: "hosts", title: t("Hosts"), url: "/system/hosts", icon: Server },
      { id: "notify", title: t("Notifications"), url: "/system/notify", icon: BellRing },
      { id: "chat-bridge", title: t("Chat bot"), url: "/system/chat-bridge", icon: Send, adminOnly: true },
      { id: "logs", title: t("Logs"), url: "/system/logs", icon: ScrollText, adminOnly: true },
      { id: "settings", title: t("System Settings"), url: "/system/settings", icon: Settings2 },
    ],
  },
];

// Single role-filtering helper consumed by both AppSidebar and SearchDialog, as
// well as the MainContent deep-link guard.
export function visibleSidebarItems(role: UserRole): NavGroup[] {
  const isAdmin = role === "admin";
  if (isAdmin) return sidebarItems;
  return sidebarItems
    .map((group) => {
      const items: NavMainItem[] = [];
      for (const item of group.items) {
        if (item.adminOnly) continue;
        if (item.subItems) {
          const subItems = item.subItems.filter((sub) => !sub.adminOnly);
          if (subItems.length > 0) items.push({ ...item, subItems });
        } else {
          items.push(item);
        }
      }
      return { ...group, items };
    })
    .filter((group) => group.items.length > 0);
}

const READONLY_ALLOWED_PREFIXES: readonly string[] = visibleSidebarItems("readonly").flatMap((group) =>
  group.items.flatMap((item) => (item.subItems ? item.subItems.map((sub) => sub.url) : [item.url])),
);

// Explicit admin-only prefixes (checked before allowed prefixes so a nested
// admin-only route like /system/intercept/approvals is not opened by a parent
// prefix like /system/intercept).
const ADMIN_ONLY_PREFIXES: readonly string[] = sidebarItems.flatMap((group) =>
  group.items.flatMap((item) => {
    if (item.subItems) {
      return item.subItems.filter((sub) => item.adminOnly || sub.adminOnly).map((sub) => sub.url);
    }
    return item.adminOnly ? [item.url] : [];
  }),
);

export function isPathAllowedForRole(pathname: string, role: UserRole): boolean {
  if (role === "admin") return true;
  const decoded = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  const normalized = decoded.replace(/\/+$/, "");
  if (ADMIN_ONLY_PREFIXES.some((prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`))) {
    return false;
  }
  return READONLY_ALLOWED_PREFIXES.some((prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`));
}
