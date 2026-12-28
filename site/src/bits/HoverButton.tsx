// Adapted from InteractiveHoverButton by Magic UI (MIT, magicui.design), rewritten without Tailwind.
import type { ButtonHTMLAttributes, ReactNode } from 'react'
export default function HoverButton({ children, icon, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { icon: ReactNode }) {
  return <button className="hb" {...props}><i className="hb__dot" /><span className="hb__t">{children}</span><span className="hb__i">{icon}</span></button>
}
