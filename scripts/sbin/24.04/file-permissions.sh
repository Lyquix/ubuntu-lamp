#!/bin/bash
# Version: 6.0.0
#
# file-permissions.sh - normalise site ownership and permissions after deploys or uploads.
#
# Purpose:
#   Give the web user ownership of the normal site tree (files 0644, directories 0755) for one
#   site, all sites, or only the WordPress themes. Generated configuration files, .htpasswd and the
#   logs directory are pruned from the walk and then explicitly restored, so a recursive operation
#   can never hand secrets or deploy configuration to the web user.
#
# Who runs it:
#   root, interactively, normally as /usr/local/sbin/file-permissions.sh (root:root 0750,
#   installed by lamp-ubuntu.sh). It takes no command-line options: it asks whether to fix all
#   sites and whether to touch only the WordPress themes.
#
# Inputs and prompts:
#   - "Fix ALL sites?" and "Fix ONLY the WordPress themes files?" (Y/N, validated);
#   - when not all sites, a numbered folder chosen from the directories under SITE_ROOT.
#   SITE_ROOT defaults to /srv/www and can be overridden in the environment (used by the tests).
#   The shared library is read from $LIB_DIR/shared/common.sh.
#
# Side effects:
#   - ownership and modes of regular files/directories below each selected site or theme;
#   - generated files reset to root:www-data 0440, .htpasswd to root:www-data 0640;
#   - logs/ reset to www-data:adm 0750 with files at 0640;
#   - theme shell scripts and node_modules/.bin entries get their executable bit back.
#
# Security rationale:
#   The walk prunes every generated path and skips symlinks (! -type l), so ownership changes never
#   follow a link out of the site. The explicit restore step runs in both full and theme-only mode
#   as a second line of defence: a deploy or an earlier command may have changed a config file, and
#   a future generated name could be missed by the prune list. Logs are pruned because Apache
#   access logs carry deploy webhook tokens.
#
# Related files:
#   scripts/lib/24.04/shared/common.sh (SITE_CONFIG_FILES, SITE_DEPLOY_FILES, secure_site_logs,
#   restore_site_file_ownership), scripts/sbin/24.04/site-setup.sh, scripts/sbin/24.04/secrets-update.sh,
#   scripts/sbin/24.04/wp-cron.sh.

# --- Bootstrap and shared paths --------------------------------------------------------------
# This script intentionally does not use set -e: it is a repair tool, and one unreadable path or
# damaged site must not stop the remaining sites from being fixed. Warnings are printed per site.
# The library is installed by lamp-ubuntu.sh; LIB_DIR is the test override. It defines the
# generated-file lists and the helpers that restore their restricted owner/mode.

# Authorized entry point for the library guard.
LYQUIX_ENTRYPOINT=1

LIB_DIR=/usr/local/lib/lyquix
[[ -r "$LIB_DIR/shared/common.sh" ]] || { echo "Missing $LIB_DIR/shared/common.sh, run lamp-ubuntu.sh first" >&2; exit 1; }
. "$LIB_DIR/shared/common.sh"

SITE_ROOT="${SITE_ROOT:-/srv/www}"
DIVIDER="\n***************************************\n\n"

# --- Prune expression ------------------------------------------------------------------------
# generated_prune_args SITE
#   Build the find expression matching everything a permission sweep must not touch: every
#   generated config/deploy file under SITE/public_html, SITE/.htpasswd and SITE/logs. The global
#   PRUNE array holds a chain of "-path ... -o" terms; fix_tree() wraps it in parentheses before
#   -prune. The site path must be exactly what find sees (no trailing slash) for -path to match,
#   which is why fix_site strips it before calling.
#   Returns 0; globals set: PRUNE.
generated_prune_args() { # generated_prune_args SITE -> sets PRUNE
	local site=$1 name
	PRUNE=()
	for name in "${SITE_CONFIG_FILES[@]}" "${SITE_DEPLOY_FILES[@]}"; do
		PRUNE+=(-path "$site/public_html/$name" -o)
	done
	PRUNE+=(-path "$site/.htpasswd" -o -path "$site/logs")
}

# --- Tree and per-site fixes -----------------------------------------------------------------
# fix_tree SITE DIR
#   Recurse over DIR (inside SITE) and normalise the ordinary site tree. generated_prune_args()
#   supplies the paths to skip. Three passes keep each concern separate: ownership, then file
#   modes, then directory modes, so the final mode of every path is explicit. ! -type l excludes
#   every symlink from both ownership and mode changes; find is not following links either. Pruned
#   paths (config files, .htpasswd, logs) keep their restricted owner/modes until fix_site restores
#   them.
#   Returns the status of the last find. The script does not use set -e, so a failure (for example a
#   race with a deploy) does not abort the remaining sites.
fix_tree() { # fix_tree SITE DIR
	local site=$1 dir=$2
	generated_prune_args "$site"
	find "$dir" \( "${PRUNE[@]}" \) -prune -o ! -type l -exec chown "$WEB_USER:$SITE_GROUP" {} +
	find "$dir" \( "${PRUNE[@]}" \) -prune -o -type f -exec chmod 644 {} +
	find "$dir" \( "${PRUNE[@]}" \) -prune -o -type d -exec chmod 755 {} +
}

# fix_site SITE THEMES_ONLY(0|1)
#   Fix one site. With THEMES_ONLY=0, walk the whole site and then secure logs/. With
#   THEMES_ONLY=1, walk only each real theme directory (a symlinked theme is ignored), because a
#   deploy may have replaced theme files while the rest of the site should stay untouched; if no
#   theme exists, print a warning instead of walking anything.
#   In both modes, restore_site_file_ownership() then puts the known generated files back to
#   root:<site group> 0440/0640. This is deliberate even in theme-only mode: the recursive step
#   must never leave a config file owned or writable by the web user.
#   Executable bits are restored last: node_modules/.bin entries (files and links) and *.sh files,
#   which deploys and archive extraction commonly reset to 0644. Log/ownership restoration failures
#   are warnings, not fatal, so one damaged site does not stop the others.
#   Globals read: WEB_USER, SITE_GROUP, SITE_CONFIG_FILES and SITE_DEPLOY_FILES.
#   There is no explicit return value; main does not inspect it.
fix_site() { # fix_site SITE THEMES_ONLY(0|1)
	local site=${1%/} themes_only=$2 theme
	local -a themes=()
	for theme in "$site"/public_html/wp-content/themes/*/; do
		[[ -d "$theme" && ! -L "${theme%/}" ]] && themes+=("${theme%/}")
	done

	if [[ "$themes_only" -eq 0 ]]; then
		printf "Updating %s\n" "$site"
		fix_tree "$site" "$site"
		secure_site_logs "$site" || printf "WARNING: could not secure %s/logs\n" "$site"
	elif [[ ${#themes[@]} -gt 0 ]]; then
		printf "Updating %s, ONLY theme/template files\n" "$site"
		for theme in "${themes[@]}"; do fix_tree "$site" "$theme"; done
	else
		printf "WARNING: No WordPress themes found in %s/public_html/wp-content/themes\n" "$site"
	fi

	printf "Restore root:%s ownership and read-only modes of the generated config files\n" "$SITE_GROUP"
	restore_site_file_ownership "$site" || printf "WARNING: could not restore the ownership of every generated file in %s\n" "$site"

	for theme in "${themes[@]}"; do
		if [[ -d "$theme/node_modules/.bin" ]]; then
			find "$theme/node_modules/.bin/" -maxdepth 1 \( -type f -o -type l \) -exec chmod +x {} + 2>/dev/null
		fi
		find "$theme" -name "*.sh" -type f -exec chmod +x {} +
	done
}

# --- Interactive main ------------------------------------------------------------------------
# main
#   Root check, then two validated Y/N prompts: all sites or one folder, and the whole tree or only
#   the WordPress themes. cd "$SITE_ROOT" makes the select list and relative paths predictable.
#   In all-sites mode every non-symlink directory is a site; otherwise the shell's select lists the
#   directories and the operator chooses one. No arguments. Returns 0 after printing Done even if
#   an individual site emitted a warning; only a non-root start or an inaccessible SITE_ROOT
#   exits 1.
main() {
	local FIXALL FIXTHEME themes_only=0 DIR site
	if [[ $EUID -ne 0 ]]; then
		echo "This script must be run as root!"
		exit 1
	fi
	cd "$SITE_ROOT" || exit 1

	# Welcome and instructions
	printf "$DIVIDER"
	printf "Lyquix file permissions script\n"
	printf "$DIVIDER"

	# Prompt whether to do all sites or a specific one. Only the first character matters; anything
	# else re-prompts, so an empty answer cannot accidentally select "all".
	while true; do
		read -p "Fix ALL sites? [Y/N] " FIXALL
		case $FIXALL in
		[YyNn]*) break ;;
		*) printf "Please answer Y or N\n" ;;
		esac
	done

	# Prompt whether to do the whole site or just the theme/template folder. Theme-only mode is for
	# routine deploys, where only wp-content/themes changed and walking uploads would be slow and
	# could touch files still being written.
	while true; do
		read -p "Fix ONLY the WordPress themes files? [Y/N] " FIXTHEME
		case $FIXTHEME in
		[YyNn]*) break ;;
		*) printf "Please answer Y or N\n" ;;
		esac
	done
	[[ $FIXTHEME =~ ^[Yy] ]] && themes_only=1

	if [[ $FIXALL =~ ^[Yy] ]]; then
		# The trailing slash gives directories only; symlinked site entries are skipped so a link
		# under SITE_ROOT cannot make the script walk outside the web root.
		for site in "$SITE_ROOT"/*/; do
			[[ -d "$site" && ! -L "${site%/}" ]] || continue
			fix_site "$site" "$themes_only"
		done
	else
		# select prints the numbered menu and assigns the chosen relative path. Empty input (EOF)
		# keeps the loop going with the invalid-selection message rather than walking "/srv/www/".
		printf "Please select folder:\n"
		select DIR in */; do
			test -n "$DIR" && break
			echo ">>> Invalid Selection"
		done
		fix_site "$SITE_ROOT/$DIR" "$themes_only"
	fi

	printf "Done\n"
}

# Only start the interactive flow when executed. Sourcing the file (as the test suite does) just
# defines the helpers, so fix_site()/fix_tree() can be tested without prompts or root.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
	main "$@"
fi
