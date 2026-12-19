# The 0.3.54 upgrade command accepts only an internal package named aegis.
# Stage the new control under that name for one transaction in a separate
# output directory. Never include the bridge in the regular package feed.
openwrt_transition() {
  local hooks="$ROOT/packaging/openwrt/hooks" stage="$work/aegis"
  local apk="$SDK/staging_dir/host/bin/apk" suffix depends file
  [[ $version == 0.3.55-r0 ]] || { echo 'Expected 0.3.55-r0 for the transition' >&2; return 64; }
  sed 's/^pkgname=frivane$/pkgname=aegis/;s/^add_group_and_user frivane$/add_group_and_user aegis/' \
    "$hooks/post-install" >"$work/post-install"
  chmod 755 "$work/post-install"
  if [[ $format == ipk ]]; then
    sed -i -e 's/^Package: frivane$/Package: aegis/' -e '/^Provides:/d' \
      -e '/^Replaces:/d' -e '/^Conflicts:/d' "$stage/CONTROL/control"
    cp "$work/post-install" "$stage/CONTROL/postinst"
    openwrt_pack_ipk "$SDK" "$stage" "$OUT" "${SOURCE_DATE_EPOCH:?}"
    file="$OUT/frivane-transition_${version}_${package_arch}.ipk"
    mv "$OUT/aegis_${version}_${package_arch}.ipk" "$file"
  else
    for suffix in conffiles rusers; do
      mv "$stage/lib/apk/packages/frivane.$suffix" "$stage/lib/apk/packages/aegis.$suffix"
    done
    depends=$(PYTHONPATH="$ROOT/packaging/openwrt" python3 -B -c 'import ipk; print(*ipk.DEPENDS)')
    file="$OUT/frivane-transition-${version}.${package_arch}.apk"
    openwrt_fakeroot "$SDK" "$stage" "$apk" mkpkg --info name:aegis --info "version:$version" \
      --info "arch:$package_arch" --info 'license:MIT OR Apache-2.0' --info 'maintainer:degree team' \
      --info 'description:Frivane upgrade from 0.3.54' --info "depends:$depends" \
      --files "$stage" --output "$file" --script "post-install:$work/post-install" \
      --script "post-upgrade:$work/post-install" --script "pre-upgrade:$hooks/pre-upgrade" \
      --script "pre-deinstall:$hooks/transition-pre-deinstall"
  fi
  sha256sum "$file"
}
