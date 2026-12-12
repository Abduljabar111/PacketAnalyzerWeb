const paths: Record<string, string> = {
  dashboard: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  computer: "M3 4h18v13H3z M12 17v4 M8 21h8",
  network: "M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4 M6 16v-4h12v4",
  server: "M3 3h18v7H3z M3 14h18v7H3z M6 6.5h1 M6 17.5h1 M15 6.5h3 M15 17.5h3",
  pause: "M8 5v14 M16 5v14",
  play: "M7 4l14 8-14 8z",
  trash: "M3 6h18 M9 6V3h6v3 M5 6l1 15h12l1-15 M10 10v7 M14 10v7",
  download: "M12 3v12 M7 10l5 5 5-5 M4 16v5h16v-5",
  sun: "M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M12 2v2 M12 20v2 M2 12h2 M20 12h2 M5 5l2 2 M17 17l2 2 M5 19l2-2 M17 7l2-2",
  moon: "M21 13a9 9 0 1 1-10-10 7 7 0 0 0 10 10z",
  info: "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0 M12 11v6 M12 7h.01",
  phone: "M7 2h10v20H7z M11 18h2",
  tablet: "M4 2h16v20H4z M11 18h2",
  laptop: "M5 3h14v14H5z M5 17l-3 4h20l-3-4",
  router: "M3 14h18v7H3z M6 14V5 M18 14V5 M7 17.5h1 M11 17.5h1 M15 17.5h1",
  switch: "M2 7h20v10H2z M5 10h3v4H5z M11 10h3v4h-3z M17 10h2v4h-2z",
  wifi: "M2 8a16 16 0 0 1 20 0 M5 12a11 11 0 0 1 14 0 M8 16a6 6 0 0 1 8 0 M12 20h.01",
  printer: "M6 8V3h12v5 M6 17H3V8h18v9h-3 M6 13h12v8H6z M17 11h1",
  camera: "M3 6h12v10H3z M15 9l6-4v12l-6-4 M9 16v5 M5 21h8",
  voip: "M3 3h18v18H3z M6 6h12v5H6z M7 14h.01 M12 14h.01 M17 14h.01 M7 17h.01 M12 17h.01 M17 17h.01",
  storage: "M3 3h18v18H3z M6 6h5v12H6z M14 6h4v12h-4z M8 15h1 M15 15h1",
  iot: "M6 6h12v12H6z M9 2v4 M15 2v4 M9 18v4 M15 18v4 M2 9h4 M2 15h4 M18 9h4 M18 15h4 M10 10h4v4h-4z",
  unknown: "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0 M9 8a3 3 0 1 1 4 3c-1 1-1 2-1 3 M12 18h.01",
  plus: "M12 4v16 M4 12h16",
  stop: "M5 5h14v14H5z",
  scan: "M3 9V3h6 M15 3h6v6 M21 15v6h-6 M9 21H3v-6 M5 12h14",
  refresh: "M20 7a9 9 0 1 0 1 9 M20 2v6h-6",
  close: "M6 6l12 12 M18 6L6 18"
};

const deviceIcons: Record<string, string> = {
  "Desktop Computer": "computer",
  "Laptop": "laptop",
  "Server": "server",
  "Mobile Phone": "phone",
  "Tablet": "tablet",
  "Router": "router",
  "Switch": "switch",
  "Wireless Access Point": "wifi",
  "IP Phone": "voip",
  "PBX / VoIP System": "voip",
  "Printer": "printer",
  "IP Camera": "camera",
  "DVR / NVR": "camera",
  "NAS / Storage": "storage",
  "IoT Device": "iot"
};

export function deviceIconName(
  type?: string | null,
  category?: string | null
): string {
  const categories: Record<string, string> = {
    "Computer": "computer",
    "Mobile Device": "phone",
    "Network Device": "network",
    "Printer": "printer",
    "Camera": "camera",
    "VoIP Device": "voip",
    "Storage Device": "storage",
    "IoT Device": "iot"
  };

  return deviceIcons[type ?? ""]
    ?? categories[category ?? ""]
    ?? "unknown";
}

export function AppIcon({ name }: { name: string }) {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{
        display: "inline-block",
        verticalAlign: "middle",
        marginInlineEnd: "0.35rem",
        flexShrink: 0
      }}
    >
      <path d={paths[name] ?? paths.unknown} />
    </svg>
  );
}
