declare module '*.json' {
  const value: Record<string, string>;
  export default value;
}

interface Window {
  strapi?: { backendURL?: string };
}
