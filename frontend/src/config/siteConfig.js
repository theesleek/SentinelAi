/**
 * Centralized Site Configuration
 * 
 * Enable or disable features like the team attribution footer here.
 */
export const siteConfig = {
    contact: {
        linkedinUrl: import.meta.env.VITE_PUBLIC_CONTACT_LINKEDIN_URL?.trim() || '',
        email: import.meta.env.VITE_PUBLIC_CONTACT_EMAIL?.trim() || '',
        projectEmail: import.meta.env.VITE_PUBLIC_PROJECT_EMAIL?.trim() || ''
    },
    features: {
        showAttribution: true
    },
    attribution: {
        title: "PROJECT TEAM",
        team: [
            {
                name: "Rishi Srivastava",
                designation: "Project Lead & Lead Developer",
                contribution: "Leads overall project development, including core architecture, backend development, AI/ML implementation, API integration, and system integration."
            },
            {
                name: "Anshika",
                designation: "Research, Quality & Documentation Lead",
                contribution: "Contributes to requirements analysis, research, test planning, validation, quality assurance, technical documentation, and project presentation."
            },
            {
                name: "Rishab",
                designation: "Frontend Development Associate",
                contribution: "Contributes frontend component implementation, UI development support, and interface refinement."
            }
        ]
    }
};
