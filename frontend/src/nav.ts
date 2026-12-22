import type { IconName } from "./icons";

export type PageId =
  | "overview"
  | "doctor"
  | "device"
  | "wizard"
  | "avb"
  | "rollback"
  | "vab"
  | "catalog"
  | "recovery"
  | "jobs"
  | "execute";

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
      { id: "doctor", label: "Host Doctor", icon: "doctor" },
      { id: "device", label: "Device Probe", icon: "device" },
      { id: "wizard", label: "Preflight Wizard", icon: "wizard" },
    ],
  },
  {
    label: "Verify",
    items: [
      { id: "avb", label: "AVB & Trust", icon: "shield" },
      { id: "rollback", label: "Rollback", icon: "rollback" },
      { id: "vab", label: "Virtual A/B", icon: "vab" },
      { id: "catalog", label: "Catalog", icon: "catalog" },
    ],
  },
  {
    label: "Recover",
    items: [{ id: "recovery", label: "Recovery Kit", icon: "recovery" }],
  },
  {
    label: "Operate",
    items: [
      { id: "jobs", label: "Jobs", icon: "jobs" },
      { id: "execute", label: "Execute (SIM)", icon: "execute" },
    ],
  },
];

export const PAGE_LABELS: Record<PageId, string> = {
  overview: "Overview",
  doctor: "Host Doctor",
  device: "Device Probe",
  wizard: "Preflight Wizard",
  avb: "AVB & Trust",
  rollback: "Rollback",
  vab: "Virtual A/B",
  catalog: "Catalog",
  recovery: "Recovery Kit",
  jobs: "Jobs",
  execute: "Execute (SIM)",
};

export function isPageId(value: string): value is PageId {
  return value in PAGE_LABELS;
}
