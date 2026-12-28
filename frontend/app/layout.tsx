import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = { title: "AegisGraph Console", robots: { index: false } };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
