import { render } from '@testing-library/react';
import { describe, it, expect } from 'vitest';
import { JsonLd } from './JsonLd';

describe('JsonLd', () => {
  it('renders a script tag with type application/ld+json', () => {
    const fixtureData = {
      "@context": "https://schema.org",
      "@type": "WebSite",
      "name": "StellarRoute",
      "url": "https://stellarroute.com"
    };

    const { container } = render(<JsonLd data={fixtureData} />);
    
    // Acceptance criteria: script type application/ld+json present
    const scriptElement = container.querySelector('script');
    expect(scriptElement).not.toBeNull();
    expect(scriptElement?.getAttribute('type')).toBe('application/ld+json');
    
    // Verify JSON content is properly serialized
    const content = scriptElement?.innerHTML;
    expect(content).toBeTruthy();
    expect(JSON.parse(content!)).toEqual(fixtureData);
  });
});
