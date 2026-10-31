import "./globals.css";
import React from "react";

export const metadata = {
  title: "ARGON // OSINT Isolation Workstation v3.0",
  description: "Isolated Dark Web Threat-Intelligence & OSINT Research Platform",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
