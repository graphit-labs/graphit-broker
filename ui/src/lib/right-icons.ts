import { Eye, HardDrive, PackageSearch, PencilLine, Radio, Sparkles, type LucideIcon } from 'lucide-react'
import type { Right } from './access'

export const RIGHT_ICON: Record<Right, LucideIcon> = {
  hub: PackageSearch,
  'storage:read': HardDrive,
  'storage:write': HardDrive,
  'storage:publish': HardDrive,
  'storage:delete': HardDrive,
  'modules:read': Eye,
  'modules:write': PencilLine,
  'presence:read': Radio,
  'presence:publish': Radio,
  ai: Sparkles,
}
