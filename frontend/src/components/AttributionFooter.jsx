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

  const { title, team, contact } = siteConfig.attribution;

  return (
    <footer className="w-full py-8 px-6 mt-auto border-t border-border/50 bg-background/50 backdrop-blur-md text-foreground/70">
      <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-center justify-between text-sm">
        
        {/* Left Side: Built By & Names */}
        <div className="flex flex-col md:flex-row items-center md:items-start gap-2 md:gap-6 text-center md:text-left">
          <span className="font-semibold text-foreground/60 tracking-widest text-xs uppercase font-mono">{title}</span>
          <div className="flex flex-wrap items-center justify-center gap-x-4 gap-y-1">
            {team.map((name, index) => (
              <span key={name} className="text-foreground/80 font-medium tracking-wide">
                {name}
                {index < team.length - 1 && <span className="hidden md:inline text-gray-700 ml-4">/</span>}
              </span>
            ))}
          </div>
        </div>

        {/* Right Side: Contact */}
        <div className="mt-4 md:mt-0 flex items-center gap-2 font-mono text-xs">
          <span className="text-foreground/60">contact-</span>
          <a 
            href={`mailto:${contact}`} 
            className="text-foreground/80 hover:text-primary transition-colors duration-300 tracking-wide"
          >
            {contact}
          </a>
        </div>
      </div>
    </footer>
  );
};
