type ScanRange = {
  value: string;
  enabled: boolean;
};

type Preferences = {
  language: "ar" | "en";
  theme: "dark" | "light";
  scan_ranges: ScanRange[];
};

let pendingSave: Promise<void> = Promise.resolve();

export async function loadPreferences(): Promise<Preferences> {
  const response = await fetch("/api/preferences", {
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error("Could not load preferences.");
  }
  return response.json();
}

export function savePreferences(update: Partial<Preferences>) {
  pendingSave = pendingSave
    .catch(() => undefined)
    .then(async () => {
      const response = await fetch("/api/preferences", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(update),
        keepalive: true,
      });
      if (!response.ok) {
        throw new Error("Could not save preferences.");
      }
    });

  void pendingSave.catch((error) => {
    console.error("Preference save failed.", error);
  });
}
