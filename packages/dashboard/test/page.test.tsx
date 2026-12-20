import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import Home from '../app/page';

describe('placeholder page', () => {
  it('renders the heading', () => {
    const html = renderToStaticMarkup(<Home />);
    expect(html).toContain('<h1>MCP Firewall</h1>');
    expect(html).toContain('read-only');
  });
});
