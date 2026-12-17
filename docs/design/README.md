# Design documents

Status: design only. Nothing in these documents is implemented unless a row says so and names the file.

- `qubes-class-mediation-design.md`: Qubes-class mediation for Lavender (window labels, mediated clipboard and files,
  policy engine and audit log, devices, disposables and templates, network compartments, honest degradation per provider,
  comparison with Qubes OS, staged plan, owner decisions D1 to D16). The daemon owns the policy engine, the audit log and
  compartment identity (sections 4, 6, 7, 8). Sections 1 and 2 (labels, clipboard, drag and drop) govern Carabiner; see
  `carabiner/docs/mediation-design-pointer.md`.
- `hypervisor-providers-xen-design.md`: Xen as a further provider next to the others (providers are equal), what KVM can
  do first, staged plan.

Both landed here on 2026-12-17 from the `review/mediation-design` and `review/xen-design` branches of
`mytop-containers`, unchanged. Companion: `native-runtime-spec.md`. Naming in the text predates the rename to
`rainbow-virtd` and Onii Rainbow; read "Lavender" and "the daemon" accordingly.
