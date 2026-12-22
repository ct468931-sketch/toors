<?php
// 兜底：即使 .htaccess 未生效，也阻止通过浏览器访问该目录的索引
http_response_code(403);
exit('Forbidden');
