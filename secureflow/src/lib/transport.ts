export function requireProductionHttpsUrl(
  value: string | undefined,
  settingName: string,
): string {
  if (!value) {
    throw new Error(`${settingName} must be configured in production.`);
  }

  try {
    const parsed = new URL(value);
    if (
      parsed.protocol !== "https:" ||
      parsed.username ||
      parsed.password ||
      parsed.search ||
      parsed.hash
    ) {
      throw new Error();
    }
  } catch {
    throw new Error(
      `${settingName} must be a valid HTTPS URL without embedded credentials, query, or fragment in production.`,
    );
  }

  return value;
}
