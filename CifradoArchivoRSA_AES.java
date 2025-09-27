import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.*;

public class CifradoArchivoRSA_AES {

    public static void main(String[] args) throws Exception {
        //  aca se generar par de claves RSA
        KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("RSA");
        keyPairGen.initialize(2048);
        KeyPair keyPair = keyPairGen.generateKeyPair();
        PublicKey publicKey = keyPair.getPublic();
        PrivateKey privateKey = keyPair.getPrivate();

        // luego se genera  la clave AES
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256); // AES-256
        SecretKey aesKey = keyGen.generateKey();

        // Generamos el IV
        SecureRandom random = new SecureRandom();
        byte[] iv = new byte[16];
        random.nextBytes(iv);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        // leemos el archivo de entrada
        String archivoEntrada = "mensaje.txt"; // archivo a cifrar
        byte[] datos = Files.readAllBytes(Paths.get(archivoEntrada));

        // ciframos el archivo con AES
        Cipher aesCipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        aesCipher.init(Cipher.ENCRYPT_MODE, aesKey, ivSpec);
        byte[] datosCifrados = aesCipher.doFinal(datos);

        // ciframos la clave AES con RSA (clave pública)
        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsaCipher.init(Cipher.ENCRYPT_MODE, publicKey);
        byte[] aesKeyCifrada = rsaCipher.doFinal(aesKey.getEncoded());

        // guardamos el archivo cifrado (claveAES + IV + datos)
        try (FileOutputStream fos = new FileOutputStream("archivo_cifrado.enc")) {
            fos.write(aesKeyCifrada.length);       // tamaño de la clave
            fos.write(aesKeyCifrada);              // clave AES cifrada
            fos.write(iv);                         // vector de inicialización
            fos.write(datosCifrados);              // datos cifrados
        }
        System.out.println("✅ Archivo cifrado: archivo_cifrado.enc");

        // ---------------- ahora desiframos ----------------

        FileInputStream fis = new FileInputStream("archivo_cifrado.enc");

        // leemos el tamaño de clave cifrada
        int keyLength = fis.read();
        byte[] aesKeyCifradaLeida = new byte[keyLength];
        fis.read(aesKeyCifradaLeida);

        // leer IV
        byte[] ivLeido = new byte[16];
        fis.read(ivLeido);

        // leemos los datos cifrados
        byte[] contenidoCifrado = fis.readAllBytes();
        fis.close();

        // desciframos la clave AES con RSA (clave privada)
        Cipher rsaDecCipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsaDecCipher.init(Cipher.DECRYPT_MODE, privateKey);
        byte[] aesKeyDescifrada = rsaDecCipher.doFinal(aesKeyCifradaLeida);

        SecretKey aesKeyRecuperada = new javax.crypto.spec.SecretKeySpec(aesKeyDescifrada, "AES");

        // desciframos el archivo con AES
        Cipher aesDecCipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        aesDecCipher.init(Cipher.DECRYPT_MODE, aesKeyRecuperada, new IvParameterSpec(ivLeido));
        byte[] datosDescifrados = aesDecCipher.doFinal(contenidoCifrado);

        // finalmente guardamos el archivo descifrado
        Files.write(Paths.get("archivo_descifrado.txt"), datosDescifrados);
        System.out.println("✅ Archivo descifrado: archivo_descifrado.txt");
    }
}
