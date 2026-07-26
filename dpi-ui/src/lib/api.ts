const isDev = import.meta.env.DEV;
export const API_BASE_URL = isDev ? "http://localhost:9876/api" : "/api";
export const WS_URL = isDev ? "ws://localhost:9876/ws" : `ws://${window.location.host}/ws`;

// Helper for fetching
export async function fetchApi(endpoint: string, options: RequestInit = {}) {
  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...options.headers,
    },
  });

  if (!response.ok) {
    let message = "API request failed";
    try {
      const data = await response.json();
      message = data.error || message;
    } catch (e) {
      // Ignore
    }
    throw new Error(message);
  }

  return response.json();
}
