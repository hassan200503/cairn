import type { IconName } from "./icons";

export type PageId =
  | "overview"
  | "flash"
  | "doctor"
  | "device"
  | "wizard"
  | "artifacts"
  | "avb"
  | "rollback"
  | "vab"
  | "catalog"
  | "recovery"
  | "devices"
  | "approvals"
  | "samsung"
  | "advisor"
  | "jobs"
  | "execute"
  | "admin"
  | "about";

export interface NavItem {
  id: PageId;
  label: string;
  icon: IconName;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const NAV_GROUPS: NavGroup[] = [
  {
    label: "Workbench",
    items: [
      { id: "overview", label: "Overview", icon: "overview" },
      { id: "flash", label: "AI Flash", icon: "flash" },
      { id: "devices", label: "Devices", icon: "device" },
    ],
  },
  {
    label: "Operate",
    items: [{ id: "jobs", label: "Jobs", icon: "jobs" }],
  },
  {
    label: "System",
    items: [
      { id: "admin", label: "AI Providers", icon: "brain" },
      { id: "about", label: "About", icon: "info" },
    ],
  },
];

export const PAGE_LABELS: Record<PageId, string> = {
  overview: "Overview",
  flash: "AI Flash",
  doctor: "Host Doctor",
  device: "Device Probe",
  wizard: "Preflight Wizard",
  artifacts: "Artifacts",
  avb: "AVB & Trust",
  rollback: "Rollback",
  vab: "Virtual A/B",
  catalog: "Catalog",
  recovery: "Recovery Kit",
  devices: "Devices",
  approvals: "Approvals",
  samsung: "Samsung Flash",
  advisor: "Advisor",
  jobs: "Jobs",
  execute: "Execute (SIM)",
  admin: "AI Providers",
  about: "About Cairn",
};

export function isPageId(value: string): value is PageId {
  return value in PAGE_LABELS;
}
