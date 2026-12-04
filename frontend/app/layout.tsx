import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "PlayGuard | Security Auditor",
  description: "Google Play app security and policy auditing workspace.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
