<?php

declare(strict_types=1);

function fetchRemoteLogo(): string
{
    $url = $_POST['logo_url'] ?? '';

    return (string) file_get_contents($url);
}

function pushToAccounting(string $payload): void
{
    $ch = curl_init('https://accounting.example.com/import');
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
    curl_exec($ch);
}

function importInvoiceXml(): SimpleXMLElement|false
{
    $xml = file_get_contents('php://input');

    return simplexml_load_string($xml, SimpleXMLElement::class, LIBXML_NOENT | LIBXML_DTDLOAD);
}

function pingHost(): void
{
    $host = $_GET['host'] ?? 'localhost';
    echo '<pre>' . shell_exec("ping -c 1 $host") . '</pre>';
}

function applyDiscountFormula(float $total): float
{
    $formula = $_POST['formula'] ?? '$total';

    return (float) eval("return $formula;");
}
