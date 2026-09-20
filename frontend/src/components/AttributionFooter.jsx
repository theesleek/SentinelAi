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
    <footer className="w-full py-8 px-6 mt-auto border-t border-gray-800 bg-gray-950 text-gray-400">
      <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-center justify-between text-sm">
        
        {/* Left Side: Built By & Names */}
        <div className="flex flex-col md:flex-row items-center md:items-start gap-2 md:gap-6 text-center md:text-left">
          <span className="font-semibold text-gray-500 tracking-wider text-xs uppercase">{title}</span>
          <div className="flex flex-wrap items-center justify-center gap-x-4 gap-y-1">
            {team.map((name, index) => (
              <span key={name} className="text-gray-300 font-medium">
                {name}
                {index < team.length - 1 && <span className="hidden md:inline text-gray-700 ml-4">•</span>}
              </span>
            ))}
          </div>
        </div>

        {/* Right Side: Contact */}
        <div className="mt-4 md:mt-0 flex items-center gap-2">
          <span className="text-gray-500">contact-</span>
          <a 
            href={`mailto:${contact}`} 
            className="text-gray-300 hover:text-white transition-colors duration-200"
          >
            {contact}
          </a>
        </div>
      </div>
    </footer>
  );
};
