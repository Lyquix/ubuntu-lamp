# Version: 6.0.0
# =============================================================================
# Apache tuning and module overrides
# =============================================================================
# Rendered by lamp-ubuntu.sh into the combined /etc/apache2/conf-available/lyquix.conf
# and enabled with a2enconf lyquix. Apache loads conf-enabled after mods-enabled,
# so these values override the stock module configuration without editing
# mpm_event.conf, deflate.conf, mime.conf or dir.conf.
# =============================================================================

<IfModule mpm_event_module>
	StartServers		{{STARTSERVERS}}
	ServerLimit		{{SERVERLIMIT}}
	MinSpareThreads		{{MINSPARETHREADS}}
	MaxSpareThreads		{{MAXSPARETHREADS}}
	ThreadLimit		{{THREADLIMIT}}
	ThreadsPerChild		{{THREADSPERCHILD}}
	MaxRequestWorkers	{{MAXREQUESTWORKERS}}
	MaxConnectionsPerChild	10000
</IfModule>

# Compress SVG and web-font responses, which WordPress themes commonly serve uncompressed.
<IfModule mod_deflate.c>
	AddOutputFilterByType DEFLATE image/svg+xml
	AddOutputFilterByType DEFLATE application/x-font-woff
	AddOutputFilterByType DEFLATE application/x-font-woff2
	AddOutputFilterByType DEFLATE application/vnd.ms-fontobject
	AddOutputFilterByType DEFLATE application/x-font-ttf
	AddOutputFilterByType DEFLATE application/x-font-otf
</IfModule>

# Register modern font MIME types so Apache negotiates them correctly.
<IfModule mod_mime.c>
	AddType application/x-font-woff2 .woff2
	AddType application/x-font-otf .otf
	AddType application/x-font-ttf .ttf
</IfModule>

# Make index.php the directory index. DirectoryIndex is a list directive, so reset the inherited stock list first;
# otherwise the stock index.html remains first and is served before index.php.
<IfModule mod_dir.c>
	DirectoryIndex disabled
	DirectoryIndex index.php
</IfModule>
