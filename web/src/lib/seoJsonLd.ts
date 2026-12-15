import type { FaqItem } from '../i18n/toolFaqs';
import { localizePath } from '../i18n/tools';
import type { Locale, ToolMeta } from '../i18n/types';

export function buildHomeJsonLd(locale: Locale, description: string): Record<string, unknown> {
  const url = `https://binray.dev${localizePath('/', locale)}`;
  return {
    '@context': 'https://schema.org',
    '@type': 'WebApplication',
    name: 'Binray',
    url,
    description,
    applicationCategory: 'SecurityApplication',
    operatingSystem: 'Any (WebAssembly)',
    offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
  };
}

export function buildToolJsonLd(
  tool: ToolMeta,
  locale: Locale,
  faqs: FaqItem[]
): Array<Record<string, unknown>> {
  const url = `https://binray.dev${localizePath(tool.path, locale)}`;
  const homeUrl = `https://binray.dev${localizePath('/', locale)}`;
  return [
    {
      '@context': 'https://schema.org',
      '@type': 'SoftwareApplication',
      name: tool.title[locale],
      description: tool.summary[locale],
      url,
      applicationCategory: 'DeveloperApplication',
      operatingSystem: tool.layer === 'wasm' ? 'Browser / WebAssembly' : 'Linux Sandbox',
      offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
    },
    {
      '@context': 'https://schema.org',
      '@type': 'BreadcrumbList',
      itemListElement: [
        { '@type': 'ListItem', position: 1, name: 'Binray', item: homeUrl },
        { '@type': 'ListItem', position: 2, name: tool.shortLabel, item: url },
      ],
    },
    {
      '@context': 'https://schema.org',
      '@type': 'FAQPage',
      mainEntity: faqs.map((f) => ({
        '@type': 'Question',
        name: f.q,
        acceptedAnswer: { '@type': 'Answer', text: f.a },
      })),
    },
  ];
}
