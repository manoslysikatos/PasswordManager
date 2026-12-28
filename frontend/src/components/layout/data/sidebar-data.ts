import { House, Monitor, Palette, Settings } from 'lucide-react'
import { type SidebarData } from '../types'

// Only pages that exist. Vaults, credentials, rotation, pending keys, users and roles are
// added here as they are built.
export const sidebarData: SidebarData = {
  navGroups: [
    {
      title: 'General',
      items: [{ title: 'Home', url: '/', icon: House }],
    },
    {
      title: 'Account',
      items: [
        {
          title: 'Settings',
          icon: Settings,
          items: [
            { title: 'Appearance', url: '/settings/appearance', icon: Palette },
            { title: 'Display', url: '/settings/display', icon: Monitor },
          ],
        },
      ],
    },
  ],
}
