/**
 * Loader for curated sample code snippets (3 per mode) stored in samples.json.
 */

let cachedSamples = null;

/**
 * Fetch and cache curated sample snippets for all modes.
 * @returns {Promise<Record<string, Array<object>>>}
 */
export async function loadSamples() {
  if (cachedSamples) {
    return cachedSamples;
  }
  try {
    const samplesUrl = new URL("../samples.json", import.meta.url);
    const response = await fetch(samplesUrl, { method: "GET" });
    if (!response.ok) {
      return {};
    }
    cachedSamples = await response.json();
    return cachedSamples;
  } catch {
    return {};
  }
}
