export function downloadExport(
  filename: string,
  contents: string,
  _mediaType: string,
) {
  const frame = document.createElement("iframe");
  frame.name = `export-${crypto.randomUUID()}`;
  frame.hidden = true;
  document.body.append(frame);

  const form = document.createElement("form");
  form.method = "POST";
  form.action = "/api/export/download";
  form.target = frame.name;
  form.hidden = true;

  for (const [name, value] of Object.entries({ filename, contents })) {
    const input = document.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = value;
    form.append(input);
  }

  document.body.append(form);
  form.submit();
  form.remove();

  window.setTimeout(() => frame.remove(), 120_000);
}

export function escapeCsvField(field: string): string {
  const safe = /^[\s]*[=+\-@]|^[\t\r\n]/.test(field)
    ? "'" + field
    : field;
  return '"' + safe.replace(/"/g, '""') + '"';
}
