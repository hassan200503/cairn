export type IconName =
  | "overview"
  | "doctor"
  | "device"
  | "wizard"
  | "shield"
  | "rollback"
  | "vab"
  | "catalog"
  | "recovery"
  | "jobs"
  | "execute"
  | "menu"
  | "close"
  | "refresh"
  | "check"
  | "alert"
  | "info"
  | "arrow"
  | "chevron"
  | "lock"
  | "terminal"
  | "clock"
  | "spark"
  | "layers"
  | "play"
  | "stop"
  | "copy"
  | "search"
  | "flash"
  | "brain";

const PATHS: Record<IconName, string[]> = {
  overview: [
    "M4 4h6v6H4z",
    "M14 4h6v6h-6z",
    "M4 14h6v6H4z",
    "M14 14h6v6h-6z",
  ],
  doctor: [
    "M3 12h4l2-5 4 10 2-5h6",
    "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z",
  ],
  device: [
    "M7 2h10a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2Z",
    "M11 18h2",
  ],
  wizard: [
    "M5 4h14v16H5z",
    "M9 8h6",
    "M9 12h6",
    "M9 16h3",
    "m16 3 1 2 2 1-2 1-1 2-1-2-2-1 2-1z",
  ],
  shield: [
    "M12 3 4 6v6c0 5 3.5 7.5 8 9 4.5-1.5 8-4 8-9V6z",
    "m9 12 2 2 4-4",
  ],
  rollback: [
    "M3 12a9 9 0 1 0 3-6.7",
    "M3 4v5h5",
    "M12 8v4l3 2",
  ],
  vab: [
    "M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Z",
    "M4 7v5c0 1.7 3.6 3 8 3s8-1.3 8-3V7",
    "M4 12v5c0 1.7 3.6 3 8 3s8-1.3 8-3v-5",
  ],
  catalog: [
    "M5 3h11l3 3v15H5z",
    "M9 8h6",
    "M9 12h6",
    "M9 16h4",
  ],
  recovery: [
    "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z",
    "M12 7v5l3 2",
    "M8 21h8",
  ],
  jobs: [
    "M4 6h16",
    "M4 12h16",
    "M4 18h10",
    "M18 16v4",
    "M16 18h4",
  ],
  execute: [
    "M6 4v16l14-8z",
  ],
  menu: ["M4 6h16", "M4 12h16", "M4 18h16"],
  close: ["M6 6l12 12", "M18 6 6 18"],
  refresh: ["M20 7v5h-5", "M4 17v-5h5", "M6.1 8.5A7 7 0 0 1 19 10", "M17.9 15.5A7 7 0 0 1 5 14"],
  check: ["m5 12 4 4L19 6"],
  alert: ["M12 3 2.5 20h19z", "M12 9v5", "M12 17h.01"],
  info: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z", "M12 11v5", "M12 8h.01"],
  arrow: ["M5 12h14", "m13 6 6 6-6 6"],
  chevron: ["m9 6 6 6-6 6"],
  lock: ["M6 11h12v10H6z", "M8 11V8a4 4 0 0 1 8 0v3"],
  terminal: ["m4 7 5 5-5 5", "M12 17h8"],
  clock: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z", "M12 7v5l3 2"],
  spark: ["m12 3 1.8 4.9L19 9.7l-4.2 3 .5 5.3-4.3-2.6L6.7 18l.5-5.3-4.2-3 5.2-1.8z"],
  layers: ["m12 3 9 5-9 5-9-5z", "m3 12 9 5 9-5", "m3 16 9 5 9-5"],
  play: ["M8 5v14l11-7z"],
  stop: ["M6 6h12v12H6z"],
  copy: ["M8 8h12v12H8z", "M4 16V4h12"],
  search: ["M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16Z", "m21 21-4.3-4.3"],
  flash: ["M13 2 4 14h6l-1 8 9-12h-6z"],
  brain: [
    "M9.5 4a3.5 3.5 0 0 0-3.5 3.5v.2A3.5 3.5 0 0 0 4 11a3.5 3.5 0 0 0 1.5 2.9 3.5 3.5 0 0 0 4 5.1V4Z",
    "M14.5 4A3.5 3.5 0 0 1 18 7.5v.2A3.5 3.5 0 0 1 20 11a3.5 3.5 0 0 1-1.5 2.9 3.5 3.5 0 0 1-4 5.1V4Z",
    "M12 4v15",
  ],
};

interface IconProps {
  name: IconName;
  size?: number;
  className?: string;
  strokeWidth?: number;
}

export function Icon({ name, size = 18, className, strokeWidth = 1.8 }: IconProps) {
  return (
    <svg
      aria-hidden="true"
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      {PATHS[name].map((d, index) => (
        <path key={index} d={d} />
      ))}
    </svg>
  );
}
