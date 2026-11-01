Do you have what it takes to be an alibi?! Never fear, we will trace down every single artifact thats produced by an llm ai model. We will expose them to the world. We will show them that humans are superior. We are alibitrace. 

## 1. SETUP ALIBITRACE
1. Pull the latest AlibiTrace repo from Github.  
2. Skip to Step 7 if you don't want to setup ollama on your machine.

## 2 SETUP THE LLM TO GENERATE ACTIVITY
1. Download Ollama & Hermes on your computer.  
- Verify ollama has been installed.  
 ```ollama --version```
- Download a suitable ollama model onto your machine
```ollama pull qwen3:14b```

3. In project root, run the following command:  
```ollama create EvilAlibi -f Modelfile```

## 3. Use the LLM!  
1. Open ollama application on your PC. It will look like this. ![alt text](docs/images/image.png)

2. Use the EvilAlibi model that you created and generate some evil stuff.

3. Open the hermes application and try out the hermes agent to create files or edit your spreadsheet or spread your cheeks.

## 4. DOWNLOAD KAPE
1. Download KAPE from kroll.com/kape. It’s free but needs registration. Unzip it to C:\Tools\KAPE. 

2. Run ```powershell -ExecutionPolicy Bypass -File .\Get-KAPEUpdate.ps1``` in the ```C:\Tools\KAPE``` folder.

3. Run ```./kape.exe --sync``` in the ```C:\Tools\KAPE``` folder

## 5. ADD OUR KAPE EXTENSION TO KAPE
1. From the AlibiTrace repo: ```Windows Solution\kape\Targets\AlibiTrace*.tkape``` → three .tkape files
   Into KAPE: ```C:\Tools\KAPE\Targets\AlibiTrace\```.  Your C:/Tools/Kape/Targets folder should look like this.
   ![alt text](docs/images/image-1.png) 

2. From the repo: ```Windows Solution\kape\Modules\``` → two .mkape files
Into KAPE: ```C:\Tools\KAPE\Modules\AlibiTrace\``` 

## 6. Run KAPE to retrieve the LLM artifacts
1. Run the following in the KAPE tool folder. 
```.\kape.exe --tsource C: --tdest E:\Evidence\Collection --target AlibiTrace_Hermes,AlibiTrace_Ollama_Runtime,AlibiTrace_Ollama_Desktop --tflush```

2. Your files should be in ```E:\Evidence\Collection``` or wherever you specify.

3. Zip the evidence sources. I zipped inside the collection folder. So that there wont be a nested folder. 
![alt text](docs/images/image-3.png)


## 7. Start the Web UI Platform
1. ```python -m alibitrace ui```
![alt text](docs/images/image-2.png)

2. Upload the evidence files zipped. (Use the provided VeryEvilActivity.zip if you're lazy to download ollama and generate the artifacts.)

3. FINALLY YOU CAN SEE WHAT THE USER DID WITH HIS LOCAL LLM.
![alt text](docs/images/image-4.png)