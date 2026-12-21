package redaction

// StrictLegacySlashDefault is the strict legacy-slash mode every production
// gate runs with. The unmodified legacy wire auditor rejects slash-joined
// prose and bare route tokens on every L1 frame regardless of host
// configuration, so the kernel must catch the same shapes before they leave.
// config.Sidecar.StrictLegacySlash can therefore only confirm this mode, not
// turn it off; tests may still construct a non-strict gate explicitly.
const StrictLegacySlashDefault = true

// EffectiveStrictLegacySlash returns the strict legacy-slash mode for a
// production constructor given the configured value.
func EffectiveStrictLegacySlash(configured bool) bool {
	return configured || StrictLegacySlashDefault
}
