import React from 'react';
import { Mail, ExternalLink } from 'lucide-react';
import { siteConfig } from '../config/siteConfig';

const contacts = [
  siteConfig.contact.linkedinUrl && {
    label: 'LinkedIn',
    value: 'LinkedIn',
    href: siteConfig.contact.linkedinUrl,
    icon: ExternalLink,
    external: true,
  },
  siteConfig.contact.email && {
    label: 'Email',
    value: siteConfig.contact.email,
    href: `mailto:${siteConfig.contact.email}`,
    icon: Mail,
  },
  siteConfig.contact.projectEmail && {
    label: 'Project Email',
    value: siteConfig.contact.projectEmail,
    href: `mailto:${siteConfig.contact.projectEmail}`,
    icon: Mail,
  },
].filter(Boolean);

export const ContactPage = () => (
  <section className="flex flex-1 flex-col items-center justify-center py-12">
    <div className="w-full max-w-2xl rounded-2xl border border-border/50 bg-surface/70 p-6 sm:p-10">
      <p className="mb-2 text-xs font-mono tracking-widest text-primary">GET IN TOUCH</p>
      <h1 className="mb-8 text-3xl font-bold text-foreground">Contact</h1>
      {contacts.length > 0 ? (
        <ul className="space-y-4">
          {contacts.map(({ label, value, href, icon: Icon, external }) => (
            <li key={label}>
              <a
                href={href}
                target={external ? '_blank' : undefined}
                rel={external ? 'noopener noreferrer' : undefined}
                className="flex min-w-0 items-center gap-3 rounded-lg border border-border/50 bg-background/50 px-4 py-4 text-sm font-medium text-foreground transition-colors hover:border-primary/50 hover:text-primary sm:text-base"
              >
                <Icon aria-hidden="true" className="h-5 w-5 shrink-0 text-primary" />
                <span className="min-w-0">
                  <span className="block text-xs text-foreground/55">{label}</span>
                  <span className="block break-all">{value}</span>
                </span>
              </a>
            </li>
          ))}
        </ul>
      ) : (
        <p className="rounded-lg border border-border/50 bg-background/50 px-4 py-4 text-sm text-foreground/70">
          Public contact channels are not configured.
        </p>
      )}
    </div>
  </section>
);
