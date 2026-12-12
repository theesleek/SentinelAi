import React from 'react';
import { siteConfig } from '../config/siteConfig';

/**
 * AttributionFooter
 * 
 * A subtle, premium footer component to display team attribution.
 * Designed to feel like part of the SentinelAI X dashboard design, 
 * using Tailwind CSS for responsive, elegant styling.
 * 
 * Can be globally disabled via siteConfig.features.showAttribution.
 */
export const AttributionFooter = () => {
  if (!siteConfig.features.showAttribution) return null;

  const { title, team } = siteConfig.attribution;

  return (
    <footer className="w-full py-8 px-6 mt-auto border-t border-border/50 bg-background/50 backdrop-blur-md text-foreground/70">
      <div className="max-w-7xl mx-auto flex flex-col items-center text-sm">
        <span className="font-semibold text-foreground/60 tracking-widest text-xs uppercase font-mono mb-3">{title}</span>
        <div className="flex flex-wrap items-center justify-center gap-x-5 gap-y-2">
          {team.map((member, index) => (
            <React.Fragment key={member.name}>
              {index > 0 && <span aria-hidden="true" className="text-foreground/30">·</span>}
              <span className="text-foreground/80 font-medium tracking-wide">{member.name}</span>
            </React.Fragment>
          ))}
        </div>
      </div>
    </footer>
  );
};
