import "./globals.css";
import React from "react";
import { headers } from "next/headers";

export const metadata = {
  title: "ARGON // OSINT Isolation Workstation v3.0",
  description: "Isolated Dark Web Threat-Intelligence & OSINT Research Platform",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  const nonce = headers().get("x-nonce") ?? undefined;
  return (
    <html lang="en">
      <body data-nonce={nonce}>{children}</body>
    </html>
  );
}
