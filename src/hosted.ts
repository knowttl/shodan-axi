let profileShows = false

const off = (setting: string | undefined): boolean => setting === undefined || setting === '' || /^(false|0)$/i.test(setting)

/** A host such as Artium starts every run with SHODAN_AXI_HOSTED=1. */
export const hostedRun = (): boolean => !off(process.env.SHODAN_AXI_HOSTED)

/** Remembers whether the selected profile sets showSecrets: true. */
export function noteSwitch(showSecrets: boolean | undefined): void { profileShows = showSecrets === true }

/** Unless secrets are shown, a hosted run hides at least what 0.1.2 hid and prints no text from Shodan about a failed write. An explicit false counts as no setting. */
export const formerRules = (): boolean => {
  const setting = process.env.SHODAN_AXI_SHOW_SECRETS
  return hostedRun() && !(setting ? /^(true|1)$/i.test(setting) : profileShows)
}
