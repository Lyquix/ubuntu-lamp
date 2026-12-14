<?xml version="1.0" encoding="UTF-8"?>
<!-- Version: 6.0.0 -->
<!DOCTYPE policymap [
  <!ELEMENT policymap (policy)*>
  <!ATTLIST policymap xmlns CDATA #FIXED "">
  <!ELEMENT policy EMPTY>
  <!ATTLIST policy xmlns CDATA #FIXED "">
  <!ATTLIST policy domain NMTOKEN #REQUIRED>
  <!ATTLIST policy name NMTOKEN #IMPLIED>
  <!ATTLIST policy pattern CDATA #IMPLIED>
  <!ATTLIST policy rights NMTOKEN #IMPLIED>
  <!ATTLIST policy stealth NMTOKEN #IMPLIED>
  <!ATTLIST policy value CDATA #IMPLIED>
]>
<!--
  Lyquix ImageMagick policy for WordPress.

  The default ImageMagick policy is open and permits PDF, PostScript and SVG processing through external
  delegates. Those paths are high-risk for untrusted uploads: Ghostscript is a PDF/PostScript interpreter, SVG
  coders have had scripting and policy-bypass issues, and ImageMagick can invoke other programs such as
  LibreOffice or Inkscape. This policy allows only the raster formats WordPress needs and denies every delegate,
  filter, script coder and sensitive path.

  Policy evaluation is "last matching policy wins"; the deny-all rules therefore come before the allowlist.

  PDF and SVG files can still be uploaded and downloaded. WordPress falls back to a generic attachment preview
  when ImageMagick cannot render them.
-->
<policymap>
  <policy domain="Undefined" rights="none"/>

  <!-- Resource limits bound memory, disk, dimensions and runtime for malformed or oversized images. -->
  <policy domain="resource" name="thread" value="4"/>
  <policy domain="resource" name="time" value="30"/>
  <policy domain="resource" name="memory" value="512MiB"/>
  <policy domain="resource" name="map" value="1GiB"/>
  <policy domain="resource" name="area" value="128MP"/>
  <policy domain="resource" name="disk" value="2GiB"/>
  <policy domain="resource" name="width" value="16KP"/>
  <policy domain="resource" name="height" value="16KP"/>
  <policy domain="resource" name="list-length" value="64"/>

  <!-- Block indirect file reads, file descriptors, process/system paths and pipe or stdin/stdout paths. -->
  <policy domain="path" rights="none" pattern="@*"/>
  <policy domain="path" rights="none" pattern="fd:*"/>
  <policy domain="path" rights="none" pattern="/etc/*"/>
  <policy domain="path" rights="none" pattern="/proc/*"/>
  <policy domain="path" rights="none" pattern="/sys/*"/>
  <policy domain="path" rights="none" pattern="|*"/>
  <policy domain="path" rights="none" pattern="-"/>

  <!-- Lyquix ImageMagick policy: deny every delegate, filter and coder, then allow only web raster formats. -->
  <policy domain="delegate" rights="none" pattern="*"/>
  <policy domain="filter" rights="none" pattern="*"/>
  <!-- ImageMagick 7 module policy: WordPress never uses scripting, URL or video modules. -->
  <policy domain="module" rights="none" pattern="{MSL,MVG,URL,VIDEO}"/>
  <policy domain="coder" rights="none" pattern="*"/>
  <policy domain="coder" rights="read|write"
          pattern="{GIF,GIF87,JPEG,JPG,JPE,PNG,WEBP,AVIF,HEIC,HEIF,ICO,ICON,CUR,BMP,BMP2,BMP3,TIFF,TIFF64}"/>
</policymap>
