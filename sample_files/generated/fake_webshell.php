<?php
/*
 * SYNTHETIC WEB SHELL — FOR YARA RULE TESTING ONLY
 * This file is NOT functional and serves only as a detection test artifact.
 * Created by YARAForge sample generator.
 */

// Pattern 1: China Chopper one-liner style
// @eval($_POST['cmd']);

// Pattern 2: System execution via user input
// system($_GET['exec']);

// Pattern 3: Shell execution
// shell_exec($_REQUEST['run']);

// Pattern 4: Base64 decode execution
// eval(base64_decode($_POST['payload']));

// Pattern 5: passthru function
// passthru($_REQUEST['command']);

// This is a comment — the strings below are embedded for detection testing
$test_indicator_1 = "eval($_POST[";
$test_indicator_2 = "system($_GET[";
$test_indicator_3 = "shell_exec(";
$test_indicator_4 = "$_REQUEST[";
$test_indicator_5 = "passthru(";
$test_header = "<?php";

echo "This is a test file for YARAForge web shell detection rules.";
echo "It contains indicator strings but is NOT a functional web shell.";
?>
