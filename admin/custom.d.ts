declare module '*.json' {
  const value: Record<string, string>;
  export default value;
}

// Design system 1.x ships without type declarations.
declare module '@strapi/design-system';
declare module '@strapi/icons';

interface Window {
  strapi?: { backendURL?: string };
}
